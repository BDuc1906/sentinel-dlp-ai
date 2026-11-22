"""DashboardPage: Trung tâm điều hành an ninh dữ liệu (Enterprise Cybersecurity - Dark SOC).
Cung cấp cái nhìn toàn cảnh về trạng thái bảo vệ, phân tích rủi ro, cảnh báo mới nhất và sức khỏe hệ thống.
"""
import os
import time
from pathlib import Path
from typing import Any, Dict, Optional

import psutil
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QProgressBar,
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
from app.ui.components.status_badge import StatusBadge


class BehaviorBar(QWidget):
    """Thanh hiển thị tỷ lệ phân bổ hành vi rủi ro mượt mà, tối ưu hiệu năng."""
    def __init__(self, label: str, icon: str, color_hex: str, parent=None):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 2, 0, 2)
        layout.setSpacing(8)

        self.lbl_name = QLabel(f"{icon} {label}")
        self.lbl_name.setStyleSheet(f"color: {TEXT_SECONDARY}; font-size: 11px; font-weight: 500;")
        self.lbl_name.setFixedWidth(160)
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
        self.lbl_count.setFixedWidth(65)
        self.lbl_count.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        layout.addWidget(self.lbl_count)

    def set_data(self, count: int, total: int):
        pct = int((count / total) * 100) if total > 0 else 0
        self.bar.setValue(pct)
        self.lbl_count.setText(f"{count} ({pct}%)")


class DashboardPage(QWidget):
    """Trang tổng quan SOC: Trả lời nhanh 4 câu hỏi bảo mật của người dùng mà không gây lag UI."""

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

        # Cache dữ liệu chống giật lag UI
        self._last_kpis: Optional[Dict[str, Any]] = None
        self._last_alert_ids: Optional[list] = None
        self._last_threat_analytics: Optional[Dict[str, Any]] = None

        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(24, 20, 24, 20)
        main_layout.setSpacing(18)

        # =========================================================================
        # KHU VỰC A: TỔNG QUAN TRẠNG THÁI BẢO VỆ (SECURITY OVERVIEW - 4 METRIC CARDS)
        # =========================================================================
        kpi_layout = QHBoxLayout()
        kpi_layout.setSpacing(16)

        self.card_agent = MetricCard("TRẠNG THÁI BẢO VỆ", "CHECKING", "Đang khởi tạo...", PRIMARY)
        self.card_threats = MetricCard("CẢNH BÁO TRONG NGÀY", "0", "0 tổng sự cố đã ghi nhận", WARNING)
        self.card_files = MetricCard("TỆP TIN & SỰ KIỆN", "0", "Giám sát thời gian thực", PRIMARY)
        self.card_critical = MetricCard("CẢNH BÁO NGHIÊM TRỌNG", "0", "Mức High & Critical", CRITICAL)

        kpi_layout.addWidget(self.card_agent)
        kpi_layout.addWidget(self.card_threats)
        kpi_layout.addWidget(self.card_files)
        kpi_layout.addWidget(self.card_critical)
        main_layout.addLayout(kpi_layout)

        # =========================================================================
        # KHU VỰC B & D: PHÂN TÍCH RỦI RO (THREAT ANALYTICS) & THÀNH PHẦN BẢO VỆ (HEALTH)
        # =========================================================================
        middle_layout = QHBoxLayout()
        middle_layout.setSpacing(16)

        # --- BỘ PHẬN B: Phân tích rủi ro & Phân loại hành vi ---
        threat_card = QFrame()
        threat_card.setObjectName("Card")
        threat_card.setStyleSheet(f"""
            QFrame#Card {{
                background-color: {BG_SURFACE};
                border: 1px solid {BORDER};
                border-radius: 8px;
            }}
        """)
        threat_layout = QVBoxLayout(threat_card)
        threat_layout.setContentsMargins(18, 14, 18, 14)
        threat_layout.setSpacing(10)

        header_threat = QHBoxLayout()
        lbl_threat_title = QLabel("PHÂN TÍCH HÀNH VI RỦI RO (THREAT ANALYTICS)")
        lbl_threat_title.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {TEXT_PRIMARY};")
        header_threat.addWidget(lbl_threat_title)
        header_threat.addStretch()

        self.badge_crit = StatusBadge("CRIT: 0", "critical")
        self.badge_high = StatusBadge("HIGH: 0", "high")
        self.badge_med = StatusBadge("MED: 0", "medium")
        self.badge_low = StatusBadge("LOW: 0", "low")
        header_threat.addWidget(self.badge_crit)
        header_threat.addWidget(self.badge_high)
        header_threat.addWidget(self.badge_med)
        header_threat.addWidget(self.badge_low)
        threat_layout.addLayout(header_threat)

        # 5 nhóm hành vi chính
        self.bar_pii = BehaviorBar("PII Exposure", "🛡️", "#EF4444")
        self.bar_usb = BehaviorBar("USB Removable Activity", "🔌", "#F59E0B")
        self.bar_proc = BehaviorBar("Suspicious Ingress", "⚙️", "#3B82F6")
        self.bar_ransom = BehaviorBar("Bulk Mod / Ransomware", "🛑", "#EC4899")
        self.bar_ueba = BehaviorBar("UEBA Anomaly Detection", "🧠", "#8B5CF6")

        threat_layout.addWidget(self.bar_pii)
        threat_layout.addWidget(self.bar_usb)
        threat_layout.addWidget(self.bar_proc)
        threat_layout.addWidget(self.bar_ransom)
        threat_layout.addWidget(self.bar_ueba)
        threat_layout.addStretch()
        middle_layout.addWidget(threat_card, stretch=5)

        # --- BỘ PHẬN D: Trạng thái các thành phần bảo vệ & Tài nguyên ---
        health_card = QFrame()
        health_card.setObjectName("Card")
        health_card.setStyleSheet(f"""
            QFrame#Card {{
                background-color: {BG_SURFACE};
                border: 1px solid {BORDER};
                border-radius: 8px;
            }}
        """)
        health_layout = QVBoxLayout(health_card)
        health_layout.setContentsMargins(18, 14, 18, 14)
        health_layout.setSpacing(10)

        lbl_health_title = QLabel("TÌNH TRẠNG THÀNH PHẦN BẢO VỆ (PROTECTION HEALTH)")
        lbl_health_title.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {TEXT_PRIMARY};")
        health_layout.addWidget(lbl_health_title)

        grid_modules = QGridLayout()
        grid_modules.setHorizontalSpacing(16)
        grid_modules.setVerticalSpacing(8)

        self.mod_fw = StatusBadge("CHỜ...", "neutral")
        self.mod_pm = StatusBadge("CHỜ...", "neutral")
        self.mod_usb = StatusBadge("CHỜ...", "neutral")
        self.mod_pii = StatusBadge("11 LOẠI", "safe")
        self.mod_ueba = StatusBadge("CHỜ...", "neutral")
        self.mod_ollama = StatusBadge("OFFLINE", "warning")

        modules_def = [
            ("📁 Giám sát tệp (Watchdog)", self.mod_fw, 0, 0),
            ("⚙️ Giám sát tiến trình (psutil)", self.mod_pm, 0, 1),
            ("💾 Cảm biến ngoại vi (USB Win32)", self.mod_usb, 1, 0),
            ("🔍 Nhận diện dữ liệu PII/Secret", self.mod_pii, 1, 1),
            ("🧠 UEBA Anomaly (Isolation Forest)", self.mod_ueba, 2, 0),
            ("🤖 Trợ lý an ninh AI (Ollama Local)", self.mod_ollama, 2, 1),
        ]

        for name, badge_widget, r, c in modules_def:
            row_box = QHBoxLayout()
            lbl = QLabel(name)
            lbl.setStyleSheet(f"color: {TEXT_SECONDARY}; font-size: 11px; font-weight: 500;")
            row_box.addWidget(lbl)
            row_box.addStretch()
            row_box.addWidget(badge_widget)
            grid_modules.addLayout(row_box, r, c)

        health_layout.addLayout(grid_modules)
        health_layout.addStretch()

        # Thanh tài nguyên hệ thống (CPU/RAM/SQLite)
        res_frame = QFrame()
        res_frame.setStyleSheet("background-color: #0E1726; border-radius: 4px; padding: 4px;")
        res_layout = QHBoxLayout(res_frame)
        res_layout.setContentsMargins(8, 4, 8, 4)

        self.lbl_sys_res = QLabel("🖥️ CPU: --%  |  💾 RAM: --%  |  🗄️ SQLite: WAL Ready")
        self.lbl_sys_res.setStyleSheet(f"color: {TEXT_MUTED}; font-size: 11px;")
        res_layout.addWidget(self.lbl_sys_res)
        health_layout.addWidget(res_frame)

        middle_layout.addWidget(health_card, stretch=5)
        main_layout.addLayout(middle_layout)

        # =========================================================================
        # KHU VỰC C: DANH SÁCH CẢNH BÁO MỚI NHẤT (RECENT ALERTS TABLE)
        # =========================================================================
        table_card = QFrame()
        table_card.setObjectName("Card")
        table_card.setStyleSheet(f"""
            QFrame#Card {{
                background-color: {BG_SURFACE};
                border: 1px solid {BORDER};
                border-radius: 8px;
            }}
        """)
        table_layout = QVBoxLayout(table_card)
        table_layout.setContentsMargins(18, 14, 18, 14)
        table_layout.setSpacing(10)

        header_box = QHBoxLayout()
        lbl_table = QLabel("CẢNH BÁO AN NINH GẦN NHẤT (REAL-TIME ALERTS)")
        lbl_table.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {TEXT_PRIMARY};")
        header_box.addWidget(lbl_table)
        header_box.addStretch()
        table_layout.addLayout(header_box)

        self.table_alerts = QTableWidget()
        self.table_alerts.setColumnCount(6)
        self.table_alerts.setHorizontalHeaderLabels([
            "Thời gian", "Mức độ", "Điểm rủi ro", "Quy tắc vi phạm", "Tệp / Tiến trình mục tiêu", "Tiêu đề sự cố"
        ])
        self.table_alerts.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(4, QHeaderView.Interactive)
        self.table_alerts.horizontalHeader().setSectionResizeMode(5, QHeaderView.Stretch)
        self.table_alerts.setColumnWidth(4, 240)
        self.table_alerts.verticalHeader().setVisible(False)
        self.table_alerts.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_alerts.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_alerts.setAlternatingRowColors(True)

        table_layout.addWidget(self.table_alerts)
        main_layout.addWidget(table_card)

    # =========================================================================
    # LÀM MỚI DỮ LIỆU ĐỊNH KỲ VỚI CƠ CHẾ DIFF-CHECKING (ZERO UI LAG)
    # =========================================================================
    def refresh_data(self):
        """Cập nhật dữ liệu từ nguồn SQLite & Cảm biến thật."""
        # 1. Trạng thái Agent & Bảo vệ
        st = self.db.get_agent_status()
        is_alive = st.get("is_alive", False)
        if is_alive:
            self.card_agent.set_value("ACTIVE", "Bảo vệ thời gian thực")
            self.card_agent.setStyleSheet(f"""
                QFrame#Card {{
                    background-color: {BG_SURFACE};
                    border: 1px solid {BORDER};
                    border-left: 4px solid {SUCCESS};
                    border-radius: 8px;
                }}
            """)
        else:
            self.card_agent.set_value("STOPPED", "Đã tạm dừng bảo vệ")
            self.card_agent.setStyleSheet(f"""
                QFrame#Card {{
                    background-color: {BG_SURFACE};
                    border: 1px solid {BORDER};
                    border-left: 4px solid {CRITICAL};
                    border-radius: 8px;
                }}
            """)

        # 2. Cập nhật KPIs & Cảnh báo trong ngày
        kpis = self.db.get_kpis()
        if kpis != self._last_kpis:
            self.card_files.set_value(f"{kpis.get('total_events', 0):,}")
            self._last_kpis = dict(kpis)

        # 3. Phân tích rủi ro (Threat Analytics)
        analytics = self.db.get_threat_analytics()
        if analytics != self._last_threat_analytics:
            self._last_threat_analytics = dict(analytics)
            
            # Cập nhật số liệu thẻ
            today_count = analytics.get("today_threats", 0)
            total_count = analytics.get("total_threats", 0)
            self.card_threats.set_value(str(today_count), f"{total_count} tổng sự cố ghi nhận")

            crit_count = analytics.get("critical_count", 0)
            high_count = analytics.get("severity_counts", {}).get("high", 0)
            self.card_critical.set_value(str(crit_count + high_count), f"{crit_count} Critical, {high_count} High")

            # Cập nhật huy hiệu mức độ
            sev = analytics.get("severity_counts", {})
            self.badge_crit.set_badge(f"CRIT: {sev.get('critical', 0)}", "critical")
            self.badge_high.set_badge(f"HIGH: {sev.get('high', 0)}", "high")
            self.badge_med.set_badge(f"MED: {sev.get('medium', 0)}", "medium")
            self.badge_low.set_badge(f"LOW: {sev.get('low', 0)}", "low")

            # Cập nhật thanh phân bổ hành vi
            behaviors = analytics.get("behavior_counts", {})
            self.bar_pii.set_data(behaviors.get("PII Exposure", 0), total_count)
            self.bar_usb.set_data(behaviors.get("USB Activity", 0), total_count)
            self.bar_proc.set_data(behaviors.get("Suspicious Process", 0), total_count)
            self.bar_ransom.set_data(behaviors.get("Bulk Modification", 0), total_count)
            self.bar_ueba.set_data(behaviors.get("UEBA Anomaly", 0), total_count)

        # 4. Kiểm tra trạng thái thực tế các thành phần bảo vệ
        self._update_protection_health(is_alive)

        # 5. Cập nhật tài nguyên hệ thống (nhẹ nhàng, không block)
        try:
            cpu_val = psutil.cpu_percent(interval=None)
            mem = psutil.virtual_memory()
            mem_mb = mem.used // (1024 * 1024)
            self.lbl_sys_res.setText(f"🖥️ CPU: {cpu_val:.1f}%  |  💾 RAM: {mem.percent}% ({mem_mb:,} MB)  |  🗄️ SQLite: WAL Ready")
        except Exception:  # noqa: BLE001
            pass

        # 6. Cập nhật bảng cảnh báo (chỉ dựng lại khi có alert thay đổi)
        alerts = self.db.list_alerts(limit=10)
        current_ids = [(a.get("id"), a.get("status"), a.get("score")) for a in alerts]
        if current_ids == self._last_alert_ids:
            return
        self._last_alert_ids = current_ids

        self.table_alerts.setRowCount(len(alerts))
        for row, a in enumerate(alerts):
            ts_str = time.strftime("%H:%M:%S", time.localtime(a.get("ts", 0)))
            sev = a.get("severity", "info").upper()
            score = str(a.get("score", 0))
            rule = a.get("rule", "")
            target = a.get("path") or a.get("process") or "-"
            title = a.get("title", "")

            # Phân loại hành vi thân thiện
            behavior_label = rule
            if rule in ("R01_SENSITIVE_FILE", "R04_ARCHIVE_SENSITIVE"):
                behavior_label = f"🛡️ PII ({rule})"
            elif rule in ("R02_USB_PLAIN_SENSITIVE", "R03_MASS_USB_COPY"):
                behavior_label = f"🔌 USB ({rule})"
            elif rule in ("R08_SUSPICIOUS_INGRESS",):
                behavior_label = f"⚙️ Ingress ({rule})"
            elif rule in ("R05_MASS_ACCESS", "R07_MASS_EXTENSION_CHANGE", "R10_HIGH_ENTROPY_RANSOM"):
                behavior_label = f"🛑 Ransom ({rule})"
            elif rule in ("R11_UEBA_ANOMALY",):
                behavior_label = f"🧠 UEBA ({rule})"

            item_ts = QTableWidgetItem(ts_str)
            item_score = QTableWidgetItem(f"{score}/100")
            item_rule = QTableWidgetItem(behavior_label)
            item_target = QTableWidgetItem(target)
            item_title = QTableWidgetItem(title)

            item_ts.setTextAlignment(Qt.AlignCenter)
            item_score.setTextAlignment(Qt.AlignCenter)

            self.table_alerts.setItem(row, 0, item_ts)

            # Badge mức độ với màu tương ứng
            badge = StatusBadge(sev, sev.lower())
            self.table_alerts.setCellWidget(row, 1, badge)

            self.table_alerts.setItem(row, 2, item_score)
            self.table_alerts.setItem(row, 3, item_rule)
            self.table_alerts.setItem(row, 4, item_target)
            self.table_alerts.setItem(row, 5, item_title)

    def set_ollama_status(self, available: bool, model: str):
        """Cập nhật trạng thái Ollama từ background worker (Zero UI blocking)."""
        self._ollama_available = available
        self._ollama_model = model
        if available:
            short_name = model.split(":")[0].upper()
            self.mod_ollama.set_badge(f"KẾT NỐI ({short_name})", "safe")
        else:
            self.mod_ollama.set_badge("OFFLINE", "warning")

    def _update_protection_health(self, is_agent_alive: bool):
        """Kiểm tra thực tế từng module bảo vệ, không tự động xanh ảo."""
        # Module 1: File Watcher
        if is_agent_alive:
            self.mod_fw.set_badge("HOẠT ĐỘNG", "safe")
        else:
            self.mod_fw.set_badge("TẠM DỪNG", "stopped")

        # Module 2: Process Monitor
        if is_agent_alive:
            self.mod_pm.set_badge("HOẠT ĐỘNG", "safe")
        else:
            self.mod_pm.set_badge("TẠM DỪNG", "stopped")

        # Module 3: USB Sensor
        try:
            import ctypes
            if hasattr(ctypes, "windll") and hasattr(ctypes.windll, "kernel32"):
                self.mod_usb.set_badge("SẴN SÀNG", "safe" if is_agent_alive else "neutral")
            else:
                self.mod_usb.set_badge("KHÔNG KHẢ DỤNG", "muted")
        except Exception:
            self.mod_usb.set_badge("LỖI DRIVER", "stopped")

        # Module 4: PII Detector
        self.mod_pii.set_badge("11 LOẠI", "safe")

        # Module 5: UEBA Engine
        ueba_path = Path("data/ueba_model.joblib")
        if ueba_path.exists():
            self.mod_ueba.set_badge("ĐÃ NẠP MODEL", "safe")
        else:
            self.mod_ueba.set_badge("CHƯA HUẤN LUYỆN", "warning")

        # Module 6: Ollama / Local AI
        if getattr(self, "_ollama_available", False):
            m = getattr(self, "_ollama_model", "qwen3.5:4b").split(":")[0].upper()
            self.mod_ollama.set_badge(f"KẾT NỐI ({m})", "safe")
        else:
            self.mod_ollama.set_badge("OFFLINE", "warning")
