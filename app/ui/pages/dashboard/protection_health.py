"""Thành phần kiểm tra và chẩn đoán sức khỏe cảm biến (Protection Health)."""
from typing import Any, Dict

import psutil
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QVBoxLayout,
)

from app.theme.palette import BG_SURFACE, BORDER, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY
from app.ui.components.status_badge import StatusBadge


class ProtectionHealthWidget(QFrame):
    """Khung chẩn đoán hoạt động của 6 cảm biến và mức sử dụng tài nguyên CPU/RAM."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("Card")
        self.setStyleSheet(
            f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}"
        )
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(8)

        lbl_health_title = QLabel("TÌNH TRẠNG CẢM BIẾN (PROTECTION HEALTH)")
        lbl_health_title.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {TEXT_PRIMARY};")
        layout.addWidget(lbl_health_title)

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

        for lbl in (
            self.lbl_fw_note,
            self.lbl_pm_note,
            self.lbl_usb_note,
            self.lbl_pii_note,
            self.lbl_ueba_note,
            self.lbl_ollama_note,
        ):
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

        layout.addLayout(grid_modules)
        layout.addStretch()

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
        layout.addLayout(res_row)

    def set_ollama_status(self, is_ready: bool, model_name: str = "qwen3.5:4b"):
        if is_ready:
            self.mod_ollama.set_badge("SẴN SÀNG", "safe")
            self.lbl_ollama_note.setText(f"Mô hình {model_name} online")
        else:
            self.mod_ollama.set_badge("OFFLINE", "neutral")
            self.lbl_ollama_note.setText("Dịch vụ chưa phản hồi")

    def update_health(self, health: Dict[str, Any]):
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

        # Cập nhật thông số CPU/RAM
        try:
            proc = psutil.Process()
            cpu_pct = proc.cpu_percent(interval=None)
            mem_mb = proc.memory_info().rss / (1024 * 1024)
            self.lbl_cpu.setText(f"CPU: {cpu_pct:.1f}%")
            self.lbl_ram.setText(f"RAM: {mem_mb:.0f} MB")
        except Exception:
            pass
