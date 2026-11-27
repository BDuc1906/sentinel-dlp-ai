"""DashboardPage: Trung tâm điều hành an ninh dữ liệu (Enterprise Cybersecurity - Dark SOC v2.1).
Đáp ứng chuẩn mực thiết kế 10/10 với bộ lọc thời gian, phân tích mối đe dọa chi tiết và chẩn đoán cảm biến thực tế.
"""
import os
import time
from pathlib import Path
from typing import Any, Dict, Optional

import psutil
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.controllers.agent_controller import AgentController
from app.services.database_service import DatabaseService
from app.services.settings_service import SettingsService
from app.theme.palette import (
    ACCENT,
    BG_MAIN,
    BG_SURFACE,
    BORDER,
    CRITICAL,
    INFO,
    PRIMARY,
    SUCCESS,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    WARNING,
)
from app.ui.components.metric_card import MetricCard
from app.ui.components.risk_gauge import RiskScoreGauge
from app.ui.components.status_badge import StatusBadge


class BehaviorBar(QWidget):
    """Thanh hiển thị tỷ lệ phân bổ hành vi rủi ro mượt mà."""
    def __init__(self, label: str, icon: str, color_hex: str, parent=None):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 2, 0, 2)
        layout.setSpacing(8)

        self.lbl_name = QLabel(f"{icon} {label}")
        self.lbl_name.setStyleSheet(f"color: {TEXT_SECONDARY}; font-size: 11px; font-weight: 500;")
        self.lbl_name.setFixedWidth(165)
        layout.addWidget(self.lbl_name)

        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setValue(0)
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(8)
        self.bar.setStyleSheet(f"""
            QProgressBar {{
                background-color: #172337;
                border: 1px solid #1E2D43;
                border-radius: 4px;
            }}
            QProgressBar::chunk {{
                background-color: {color_hex};
                border-radius: 3px;
            }}
        """)
        layout.addWidget(self.bar)

        self.lbl_count = QLabel("0 (0%)")
        self.lbl_count.setStyleSheet(f"color: {TEXT_MUTED}; font-size: 11px; font-weight: 600;")
        self.lbl_count.setFixedWidth(70)
        self.lbl_count.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        layout.addWidget(self.lbl_count)

    def set_data(self, count: int, total: int):
        pct = int((count / total) * 100) if total > 0 else 0
        self.bar.setValue(pct)
        self.lbl_count.setText(f"{count} ({pct}%)")


class DashboardPage(QWidget):
    """Trang tổng quan SOC Enterprise v2.1."""

    TIME_WINDOWS = {
        0: ("24 Giờ", 86400),
        1: ("7 Ngày", 7 * 86400),
        2: ("30 Ngày", 30 * 86400),
        3: ("Tất cả", None),
    }

    def __init__(
        self,
        db_service: DatabaseService,
        settings_service: Optional[SettingsService] = None,
        agent_controller: Optional[AgentController] = None,
        parent=None,
    ):
        super().__init__(parent)
        self.db = db_service
        self.settings_svc = settings_service
        self.agent_ctrl = agent_controller
        self._current_window_sec: Optional[int] = 86400

        # Cache chống nháy giao diện
        self._last_kpis: Optional[Dict[str, Any]] = None
        self._last_threat_analytics: Optional[Dict[str, Any]] = None
        self._last_health: Optional[Dict[str, Any]] = None
        self._last_alert_ids: Optional[list] = None

        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setStyleSheet(f"QScrollArea {{ background: transparent; border: none; }}")

        content = QWidget()
        main_layout = QVBoxLayout(content)
        main_layout.setContentsMargins(20, 16, 20, 16)
        main_layout.setSpacing(16)

        # =========================================================================
        # 1. HEADER ROW: TIÊU ĐỀ & BỘ LỌC THỜI GIAN (24H, 7D, 30D, ALL)
        # =========================================================================
        filter_header = QHBoxLayout()
        lbl_dash_title = QLabel("TỔNG QUAN AN NINH & GIÁM SÁT ĐIỂM CUỐI (SOC DASHBOARD v2.1)")
        lbl_dash_title.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {TEXT_PRIMARY}; letter-spacing: 0.5px;")
        filter_header.addWidget(lbl_dash_title)
        filter_header.addStretch()

        lbl_filter = QLabel("Khoảng thời gian:")
        lbl_filter.setStyleSheet(f"font-size: 11px; color: {TEXT_MUTED};")
        filter_header.addWidget(lbl_filter)

        self.btn_time_group = QButtonGroup(self)
        self.btn_time_group.setExclusive(True)

        for btn_id, (label, w_sec) in self.TIME_WINDOWS.items():
            btn = QPushButton(label)
            btn.setCheckable(True)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setStyleSheet(f"""
                QPushButton {{
                    background-color: #111C2E;
                    border: 1px solid {BORDER};
                    color: {TEXT_SECONDARY};
                    padding: 4px 10px;
                    border-radius: 4px;
                    font-size: 11px;
                    font-weight: 600;
                }}
                QPushButton:hover {{
                    background-color: #172337;
                    color: {TEXT_PRIMARY};
                }}
                QPushButton:checked {{
                    background-color: #1E2D43;
                    border-color: {ACCENT};
                    color: {ACCENT};
                }}
            """)
            self.btn_time_group.addButton(btn, btn_id)
            filter_header.addWidget(btn)
            if btn_id == 0:
                btn.setChecked(True)

        self.btn_time_group.idClicked.connect(self._on_time_filter_changed)
        main_layout.addLayout(filter_header)

        # =========================================================================
        # 2. KHU VỰC A: 4 THẺ CHỈ SỐ KPI ĐỀ XUẤT 10/10
        # =========================================================================
        kpi_layout = QHBoxLayout()
        kpi_layout.setSpacing(14)

        self.card_agent = MetricCard("TRẠNG THÁI BẢO VỆ", "CHECKING", "Agent và cảm biến hoạt động", PRIMARY)
        self.card_threats_today = MetricCard("CẢNH BÁO HÔM NAY", "0", "Theo dữ liệu thực tế", WARNING)
        self.card_events_window = MetricCard("SỰ KIỆN ĐÃ GIÁM SÁT", "0", "Trong khoảng thời gian đã chọn", PRIMARY)
        self.card_unresolved = MetricCard("SỰ CỐ CHƯA XỬ LÝ", "0", "Mức Critical và High", CRITICAL)

        kpi_layout.addWidget(self.card_agent)
        kpi_layout.addWidget(self.card_threats_today)
        kpi_layout.addWidget(self.card_events_window)
        kpi_layout.addWidget(self.card_unresolved)
        main_layout.addLayout(kpi_layout)

        # =========================================================================
        # 3. KHU VỰC B & D: PHÂN TÍCH MỐI ĐE DỌA & PROTECTION HEALTH
        # =========================================================================
        middle_layout = QHBoxLayout()
        middle_layout.setSpacing(14)

        # --- PHÂN TÍCH MỐI ĐE DỌA (THREAT ANALYTICS) ---
        threat_card = QFrame()
        threat_card.setObjectName("Card")
        threat_card.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        threat_layout = QVBoxLayout(threat_card)
        threat_layout.setContentsMargins(16, 12, 16, 12)
        threat_layout.setSpacing(8)

        threat_top_row = QHBoxLayout()
        lbl_threat_title = QLabel("PHÂN TÍCH MỐI ĐE DỌA & HÀNH VI (THREAT ANALYTICS)")
        lbl_threat_title.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {TEXT_PRIMARY};")
        threat_top_row.addWidget(lbl_threat_title)
        threat_top_row.addStretch()

        self.badge_crit = StatusBadge("CRIT: 0", "critical")
        self.badge_high = StatusBadge("HIGH: 0", "high")
        self.badge_med = StatusBadge("MED: 0", "medium")
        self.badge_low = StatusBadge("LOW: 0", "low")
        threat_top_row.addWidget(self.badge_crit)
        threat_top_row.addWidget(self.badge_high)
        threat_top_row.addWidget(self.badge_med)
        threat_top_row.addWidget(self.badge_low)
        threat_layout.addLayout(threat_top_row)

        # 5 nhóm hành vi rủi ro
        self.bar_pii = BehaviorBar("PII Exposure", "🛡️", "#EF4444")
        self.bar_usb = BehaviorBar("USB Activity", "🔌", "#F59E0B")
        self.bar_proc = BehaviorBar("Suspicious Process", "⚙️", "#3B82F6")
        self.bar_ransom = BehaviorBar("Bulk Modification", "🛑", "#EC4899")
        self.bar_ueba = BehaviorBar("UEBA Anomaly", "🧠", "#8B5CF6")

        threat_layout.addWidget(self.bar_pii)
        threat_layout.addWidget(self.bar_usb)
        threat_layout.addWidget(self.bar_proc)
        threat_layout.addWidget(self.bar_ransom)
        threat_layout.addWidget(self.bar_ueba)

        # Top loại dữ liệu PII bị phát hiện
        top_pii_box = QHBoxLayout()
        top_pii_box.setSpacing(6)
        lbl_pii_head = QLabel("Top PII phát hiện:")
        lbl_pii_head.setStyleSheet(f"font-size: 11px; color: {TEXT_MUTED}; font-weight: 600;")
        top_pii_box.addWidget(lbl_pii_head)

        self.lbl_top_pii_tags = QLabel("Chưa phát hiện dữ liệu nhạy cảm")
        self.lbl_top_pii_tags.setStyleSheet(f"font-size: 11px; color: {ACCENT};")
        top_pii_box.addWidget(self.lbl_top_pii_tags)
        top_pii_box.addStretch()
        threat_layout.addLayout(top_pii_box)

        middle_layout.addWidget(threat_card, stretch=5)

        # --- PROTECTION HEALTH (TÌNH TRẠNG THÀNH PHẦN BẢO VỆ) ---
        health_card = QFrame()
        health_card.setObjectName("Card")
        health_card.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        health_layout = QVBoxLayout(health_card)
        health_layout.setContentsMargins(16, 12, 16, 12)
        health_layout.setSpacing(8)

        lbl_health_title = QLabel("TÌNH TRẠNG CẢM BIẾN (PROTECTION HEALTH)")
        lbl_health_title.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {TEXT_PRIMARY};")
        health_layout.addWidget(lbl_health_title)

        grid_modules = QGridLayout()
        grid_modules.setHorizontalSpacing(14)
        grid_modules.setVerticalSpacing(6)

        self.mod_fw = StatusBadge("CHỜ...", "neutral")
        self.mod_pm = StatusBadge("CHỜ...", "neutral")
        self.mod_usb = StatusBadge("CHỜ...", "neutral")
        self.mod_pii = StatusBadge("11 MẪU", "safe")
        self.mod_ueba = StatusBadge("CHỜ...", "neutral")
        self.mod_ollama = StatusBadge("OFFLINE", "neutral")

        self.lbl_fw_note = QLabel("Khởi tạo...")
        self.lbl_pm_note = QLabel("Khởi tạo...")
        self.lbl_usb_note = QLabel("Khởi tạo...")
        self.lbl_pii_note = QLabel("Đầy đủ")
        self.lbl_ueba_note = QLabel("Khởi tạo...")
        self.lbl_ollama_note = QLabel("Cục bộ")

        for lbl in (self.lbl_fw_note, self.lbl_pm_note, self.lbl_usb_note, self.lbl_pii_note, self.lbl_ueba_note, self.lbl_ollama_note):
            lbl.setStyleSheet(f"font-size: 10px; color: {TEXT_MUTED};")

        modules_def = [
            ("📁 Giám sát tệp (Watchdog)", self.mod_fw, self.lbl_fw_note, 0, 0),
            ("⚙️ Tiến trình (psutil)", self.mod_pm, self.lbl_pm_note, 0, 1),
            ("💾 Ngoại vi (USB Win32)", self.mod_usb, self.lbl_usb_note, 1, 0),
            ("🔍 Nhận diện PII/Secret", self.mod_pii, self.lbl_pii_note, 1, 1),
            ("🧠 UEBA (Isolation Forest)", self.mod_ueba, self.lbl_ueba_note, 2, 0),
            ("🤖 Trí tuệ AI (Ollama Local)", self.mod_ollama, self.lbl_ollama_note, 2, 1),
        ]

        for name, badge_widget, note_widget, r, c in modules_def:
            cell = QVBoxLayout()
            cell.setSpacing(2)
            row_box = QHBoxLayout()
            lbl = QLabel(name)
            lbl.setStyleSheet(f"color: {TEXT_SECONDARY}; font-size: 11px; font-weight: 500;")
            row_box.addWidget(lbl)
            row_box.addStretch()
            row_box.addWidget(badge_widget)
            cell.addLayout(row_box)
            cell.addWidget(note_widget)
            grid_modules.addLayout(cell, r, c)

        health_layout.addLayout(grid_modules)
        health_layout.addStretch()

        # Tài nguyên hệ thống (CPU, RAM, WAL)
        res_row = QHBoxLayout()
        res_row.setSpacing(12)
        self.lbl_cpu = QLabel("CPU: 0.0%")
        self.lbl_ram = QLabel("RAM: 0 MB")
        self.lbl_db = QLabel("SQLite: WAL")
        for l in (self.lbl_cpu, self.lbl_ram, self.lbl_db):
            l.setStyleSheet(f"color: {TEXT_MUTED}; font-size: 10.5px; font-family: monospace;")
            res_row.addWidget(l)
        res_row.addStretch()
        health_layout.addLayout(res_row)

        middle_layout.addWidget(health_card, stretch=5)
        main_layout.addLayout(middle_layout)

        # =========================================================================
        # 4. KHU VỰC C: DANH SÁCH CẢNH BÁO GẦN NHẤT (RECENT ALERTS)
        # =========================================================================
        table_card = QFrame()
        table_card.setObjectName("Card")
        table_card.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        table_layout = QVBoxLayout(table_card)
        table_layout.setContentsMargins(16, 12, 16, 12)
        table_layout.setSpacing(8)

        lbl_tbl_title = QLabel("CẢNH BÁO & SỰ CỐ MỚI NHẤT (REAL-TIME ALERTS LOG)")
        lbl_tbl_title.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {TEXT_PRIMARY};")
        table_layout.addWidget(lbl_tbl_title)

        self.table_alerts = QTableWidget()
        self.table_alerts.setColumnCount(6)
        self.table_alerts.setHorizontalHeaderLabels([
            "Thời gian", "Mức độ", "Điểm rủi ro", "Luật vi phạm", "Đối tượng tác động", "Trạng thái"
        ])
        self.table_alerts.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(3, QHeaderView.Interactive)
        self.table_alerts.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self.table_alerts.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeToContents)
        self.table_alerts.setColumnWidth(3, 190)
        self.table_alerts.verticalHeader().setVisible(False)
        self.table_alerts.setAlternatingRowColors(True)
        self.table_alerts.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_alerts.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_alerts.setFixedHeight(180)

        table_layout.addWidget(self.table_alerts)
        main_layout.addLayout(table_layout)

        scroll.setWidget(content)
        outer_layout = QVBoxLayout(self)
        outer_layout.setContentsMargins(0, 0, 0, 0)
        outer_layout.addWidget(scroll)

        self.refresh_data()

    def _on_time_filter_changed(self, btn_id: int):
        _, w_sec = self.TIME_WINDOWS.get(btn_id, ("24 Giờ", 86400))
        self._current_window_sec = w_sec
        self.refresh_data(force=True)

    def set_ollama_status(self, is_ready: bool, model_name: str = "qwen3.5:4b"):
        if is_ready:
            self.mod_ollama.set_badge("SẴN SÀNG", "safe")
            self.lbl_ollama_note.setText(f"Mô hình {model_name} online")
        else:
            self.mod_ollama.set_badge("OFFLINE", "neutral")
            self.lbl_ollama_note.setText("Dịch vụ chưa phản hồi")

    def refresh_data(self, force: bool = False):
        """Làm mới dữ liệu Dashboard mượt mà, không đơ UI."""
        # 1. Trạng thái Agent
        st = self.db.get_agent_status()
        is_alive = st["is_alive"]
        if is_alive:
            self.card_agent.set_value("ACTIVE", "Agent và cảm biến hoạt động", is_active=True, active_color=SUCCESS)
        else:
            state_text = st.get("state", "STOPPED").upper()
            self.card_agent.set_value(state_text, "Bảo vệ đang tạm dừng", is_active=False)

        # 2. Phân tích rủi ro theo khoảng thời gian
        analytics = self.db.get_threat_analytics(time_window_sec=self._current_window_sec)

        # Cập nhật KPI
        self.card_threats_today.set_value(f"{analytics['today_threats']}", "Theo dữ liệu thực tế")
        self.card_events_window.set_value(f"{analytics['events_monitored']:,}", "Trong khoảng thời gian đã chọn")
        self.card_unresolved.set_value(f"{analytics['unresolved_incidents']}", "Critical và High chưa xử lý")

        # Cập nhật Severity Badges
        sev = analytics["severity_counts"]
        self.badge_crit.set_badge(f"CRIT: {sev.get('critical', 0)}", "critical")
        self.badge_high.set_badge(f"HIGH: {sev.get('high', 0)}", "high")
        self.badge_med.set_badge(f"MED: {sev.get('medium', 0)}", "medium")
        self.badge_low.set_badge(f"LOW: {sev.get('low', 0)}", "low")

        # Cập nhật Behavior Bars
        beh = analytics["behavior_counts"]
        tot = max(1, sum(beh.values()))
        self.bar_pii.set_data(beh.get("PII Exposure", 0), tot)
        self.bar_usb.set_data(beh.get("USB Activity", 0), tot)
        self.bar_proc.set_data(beh.get("Suspicious Process", 0), tot)
        self.bar_ransom.set_data(beh.get("Bulk Modification", 0), tot)
        self.bar_ueba.set_data(beh.get("UEBA Anomaly", 0), tot)

        # Top PII Tags
        top_pii = analytics.get("top_pii", [])
        if top_pii:
            tags = " • ".join([f"{name} ({count})" for name, count in top_pii])
            self.lbl_top_pii_tags.setText(tags)
        else:
            self.lbl_top_pii_tags.setText("Không phát hiện dữ liệu nhạy cảm trong kỳ")

        # 3. Protection Health chi tiết
        health = self.db.get_sensor_health_details()
        fw = health.get("file_watcher", {})
        pm = health.get("process_monitor", {})
        usb = health.get("usb_monitor", {})
        pii = health.get("pii_detector", {})
        ueba = health.get("ueba_model", {})

        self.mod_fw.set_badge(fw.get("status", "CHỜ..."), fw.get("type", "neutral"))
        self.lbl_fw_note.setText(fw.get("note", ""))

        self.mod_pm.set_badge(pm.get("status", "CHỜ..."), pm.get("type", "neutral"))
        self.lbl_pm_note.setText(pm.get("note", ""))

        self.mod_usb.set_badge(usb.get("status", "CHỜ..."), usb.get("type", "neutral"))
        self.lbl_usb_note.setText(usb.get("note", ""))

        self.mod_pii.set_badge(pii.get("status", "11 MẪU"), pii.get("type", "safe"))
        self.lbl_pii_note.setText(pii.get("note", ""))

        self.mod_ueba.set_badge(ueba.get("status", "CHỜ..."), ueba.get("type", "neutral"))
        self.lbl_ueba_note.setText(ueba.get("note", ""))

        # 4. Tài nguyên hệ thống
        try:
            proc = psutil.Process()
            cpu_pct = proc.cpu_percent(interval=None)
            mem_mb = proc.memory_info().rss / (1024 * 1024)
            self.lbl_cpu.setText(f"CPU: {cpu_pct:.1f}%")
            self.lbl_ram.setText(f"RAM: {mem_mb:.0f} MB")
        except Exception:
            pass

        # 5. Bảng cảnh báo gần nhất
        alerts = self.db.list_alerts(limit=10)
        curr_ids = [a["id"] for a in alerts]
        if not force and curr_ids == self._last_alert_ids:
            return
        self._last_alert_ids = curr_ids

        self.table_alerts.setRowCount(len(alerts))
        for row, a in enumerate(alerts):
            ts_str = time.strftime("%H:%M:%S", time.localtime(a.get("ts", 0)))
            sev_str = a.get("severity", "info").upper()
            score_str = f"{a.get('score', 0)}/100"
            rule_str = a.get("rule", "")
            target_str = a.get("path") or a.get("process") or a.get("title") or "-"
            status_str = "Chờ xử lý" if a.get("status") == "open" else "Đã xử lý"

            item_ts = QTableWidgetItem(ts_str)
            item_ts.setTextAlignment(Qt.AlignCenter)
            badge_sev = StatusBadge(sev_str, a.get("severity", "info").lower())
            item_score = QTableWidgetItem(score_str)
            item_score.setTextAlignment(Qt.AlignCenter)
            item_rule = QTableWidgetItem(rule_str)
            item_target = QTableWidgetItem(target_str)
            item_target.setToolTip(target_str)
            badge_st = StatusBadge(status_str, "warning" if a.get("status") == "open" else "safe")

            self.table_alerts.setItem(row, 0, item_ts)
            self.table_alerts.setCellWidget(row, 1, badge_sev)
            self.table_alerts.setItem(row, 2, item_score)
            self.table_alerts.setItem(row, 3, item_rule)
            self.table_alerts.setItem(row, 4, item_target)
            self.table_alerts.setCellWidget(row, 5, badge_st)
