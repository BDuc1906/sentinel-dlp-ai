"""ReportsPage: Báo cáo an ninh định kỳ, thống kê sự cố và xuất biên bản kiểm toán (Audit Report)."""
import time
from pathlib import Path
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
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
from app.ui.components.metric_card import MetricCard


class ReportsPage(QWidget):
    def __init__(self, db_service: DatabaseService, parent=None):
        super().__init__(parent)
        self.db = db_service

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(16)

        # 1. Action bar: Xuất báo cáo
        act_card = QFrame()
        act_card.setObjectName("Card")
        act_card.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        act_layout = QHBoxLayout(act_card)
        act_layout.setContentsMargins(18, 12, 18, 12)
        act_layout.setSpacing(12)

        lbl_t = QLabel("BÁO CÁO KIỂM TOÁN AN NINH DỮ LIỆU & RỦI RO HỆ THỐNG")
        lbl_t.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {TEXT_PRIMARY};")
        act_layout.addWidget(lbl_t)
        act_layout.addStretch()

        self.btn_export_md = QPushButton("📥 Xuất báo cáo Markdown")
        self.btn_export_md.clicked.connect(self._export_markdown)
        self.btn_export_md.setStyleSheet(f"""
            QPushButton {{
                background-color: {PRIMARY};
                color: #FFFFFF;
                font-weight: 600;
                border-radius: 6px;
                padding: 6px 14px;
            }}
            QPushButton:hover {{
                background-color: #2563EB;
            }}
        """)
        act_layout.addWidget(self.btn_export_md)

        self.btn_refresh = QPushButton("🔄 Tải lại số liệu")
        self.btn_refresh.clicked.connect(self.refresh_report)
        act_layout.addWidget(self.btn_refresh)

        layout.addWidget(act_card)

        # 2. Summary KPI row
        kpi_box = QHBoxLayout()
        kpi_box.setSpacing(14)
        self.c_total = MetricCard("Tổng sự kiện đã kiểm toán", "0", "Thời gian thực", PRIMARY)
        self.c_alerts = MetricCard("Tổng sự cố bảo mật", "0", "Bao gồm R01-R11", WARNING)
        self.c_handled = MetricCard("Sự cố đã khắc phục", "0", "Tỷ lệ xử lý cao", SUCCESS)
        self.c_fp = MetricCard("Báo động giả", "0", "False Positives", TEXT_MUTED)

        kpi_box.addWidget(self.c_total)
        kpi_box.addWidget(self.c_alerts)
        kpi_box.addWidget(self.c_handled)
        kpi_box.addWidget(self.c_fp)
        layout.addLayout(kpi_box)

        # 3. Report Preview Browser
        prev_card = QFrame()
        prev_card.setObjectName("Card")
        prev_card.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        prev_layout = QVBoxLayout(prev_card)
        prev_layout.setContentsMargins(18, 14, 18, 14)
        prev_layout.setSpacing(8)

        lbl_prev = QLabel("XEM TRƯỚC BẢN KIỂM TOÁN TỔNG HỢP (EXECUTIVE SECURITY SUMMARY)")
        lbl_prev.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {TEXT_PRIMARY};")
        prev_layout.addWidget(lbl_prev)

        self.txt_preview = QTextBrowser()
        self.txt_preview.setStyleSheet(f"background-color: #0D1828; border: 1px solid {BORDER}; border-radius: 6px; padding: 16px; font-size: 13px; color: {TEXT_PRIMARY};")
        prev_layout.addWidget(self.txt_preview)

        layout.addWidget(prev_card)

        self.refresh_report()

    def refresh_report(self):
        kpis = self.db.get_kpis()
        self.c_total.set_value(f"{kpis.get('total_events', 0):,}")
        
        all_alerts = self.db.list_alerts(limit=500)
        total_a = len(all_alerts)
        self.c_alerts.set_value(str(total_a))

        handled = sum(1 for a in all_alerts if a.get("status") == "handled")
        fp = sum(1 for a in all_alerts if a.get("status") == "false_positive")
        open_a = sum(1 for a in all_alerts if a.get("status") == "open")

        self.c_handled.set_value(str(handled))
        self.c_fp.set_value(str(fp))

        # Build Markdown/HTML Preview
        rules = self.db.get_alerts_by_rule()
        rule_rows_html = "".join([f"<li><code>{r['rule']}</code>: <b>{r['count']}</b> sự cố</li>" for r in rules]) or "<li>Chưa có sự cố nào</li>"

        report_html = f"""
        <h2 style="color: #22D3EE; margin-bottom: 2px;">BÁO CÁO TỔNG KẾT AN NINH DỮ LIỆU & PHÒNG NGỪA RỦI RO</h2>
        <p style="color: #93A4BA; margin-top: 0;"><b>Hệ thống:</b> Sentinel DLP & Threat Defense v2.0 | <b>Thời điểm tạo:</b> {time.strftime('%H:%M:%S ngày %d/%m/%Y')}</p>
        <hr style="border: 1px solid #2A3A52;">
        
        <h3>1. Chỉ số tổng quan hệ thống</h3>
        <ul>
            <li>Tổng số sự kiện giám sát từ cảm biến: <b>{kpis.get('total_events', 0):,}</b></li>
            <li>Tổng số sự cố an ninh được phát hiện: <b>{total_a}</b></li>
            <li>Sự cố đang chờ người dùng xử lý: <b style="color: #F59E0B;">{open_a}</b></li>
            <li>Sự cố đã khắc phục an toàn: <b style="color: #34D399;">{handled}</b></li>
            <li>Tỷ lệ báo động giả (False Positive): <b>{fp} ({round(fp/total_a*100, 1) if total_a else 0}%)</b></li>
        </ul>

        <h3>2. Phân bố sự cố theo ma trận luật & UEBA</h3>
        <ul>
            {rule_rows_html}
        </ul>

        <h3>3. Cam kết an toàn & quyền riêng tư</h3>
        <p>Hệ thống tuân thủ nghiêm ngặt nguyên tắc <b>Zero Raw PII Storage</b>. Mọi mẫu dữ liệu phát hiện trong tệp và nhật ký đều được che giấu (masking) theo chuẩn an toàn trước khi lưu trữ hoặc suy luận AI.</p>
        """
        self.txt_preview.setHtml(report_html)

    def _export_markdown(self):
        dest, _ = QFileDialog.getSaveFileName(self, "Lưu báo cáo kiểm toán", "BaoCao_AnNinh_DLP.md", "Markdown (*.md)")
        if dest:
            kpis = self.db.get_kpis()
            rules = self.db.get_alerts_by_rule()
            rule_text = "\n".join([f"- `{r['rule']}`: {r['count']} sự cố" for r in rules])

            md = f"""# BÁO CÁO KIỂM TOÁN AN NINH DỮ LIỆU & PHÒNG NGỪA RỦI RO
**Hệ thống:** Sentinel DLP & Threat Defense v2.0
**Thời điểm tạo:** {time.strftime('%H:%M:%S ngày %d/%m/%Y')}

---

## 1. Tổng quan tình trạng bảo mật
- **Tổng sự kiện giám sát:** {kpis.get('total_events', 0)}
- **Cảnh báo mức cao (High):** {kpis.get('high_alerts', 0)}
- **Cảnh báo mức trung bình (Medium):** {kpis.get('medium_alerts', 0)}
- **Hành động chờ duyệt:** {kpis.get('pending_actions', 0)}

## 2. Thống kê theo luật phát hiện
{rule_text}

## 3. Kết luận và Khuyến nghị
- Cơ chế Human-in-the-Loop được áp dụng nghiêm ngặt cho toàn bộ hành động cách ly và dừng tiến trình.
- Toàn bộ suy luận AI được thực hiện cục bộ qua Ollama Qwen 3.5 4B, không rò rỉ dữ liệu lên Cloud.
"""
            Path(dest).write_text(md, encoding="utf-8")
            QMessageBox.information(self, "Thành công", f"Đã xuất báo cáo kiểm toán thành công:\n{dest}")
