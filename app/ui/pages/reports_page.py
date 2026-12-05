"""ReportsPage: Báo cáo an ninh định kỳ, thống kê sự cố và Bộ kiểm định khoa học Validated MVP.
Cung cấp bằng chứng thực nghiệm định lượng 5 trụ cột chuẩn doanh nghiệp (Enterprise SLA).
"""
import json
import time
from pathlib import Path
from typing import Any, Dict

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from app.services.database_service import DatabaseService
from app.theme.icons import get_icon
from app.theme.palette import (
    ACCENT,
    BG_SURFACE,
    BG_SURFACE_ELEVATED,
    BORDER,
    CRITICAL,
    PRIMARY,
    SUCCESS,
    SUCCESS_BG,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    WARNING,
)
from app.ui.components.metric_card import MetricCard
from app.workers.validation_worker import ValidationWorker


class ReportsPage(QWidget):
    def __init__(self, db_service: DatabaseService, parent=None):
        super().__init__(parent)
        self.db = db_service
        self._val_worker = None

        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(20, 16, 20, 16)
        main_layout.setSpacing(12)

        # Main Tab Widget
        self.tabs = QTabWidget()
        self.tabs.setStyleSheet(f"""
            QTabWidget::pane {{
                border: 1px solid {BORDER};
                background-color: {BG_SURFACE};
                border-radius: 8px;
                padding: 14px;
            }}
            QTabBar::tab {{
                background-color: #111C2E;
                color: {TEXT_SECONDARY};
                padding: 10px 20px;
                font-size: 13px;
                font-weight: 600;
                border: 1px solid {BORDER};
                border-bottom: none;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                margin-right: 6px;
            }}
            QTabBar::tab:selected {{
                background-color: {BG_SURFACE};
                color: {ACCENT};
                font-weight: 700;
                border-bottom: 2px solid {ACCENT};
            }}
        """)

        from app.theme.icons import get_icon

        # Tab 1: Kiểm toán An ninh Định kỳ
        self.tab_audit = self._build_audit_tab()
        self.tabs.addTab(self.tab_audit, get_icon("reports", color=ACCENT, size=16), "Kiểm toán An ninh & Sự cố")

        # Tab 2: Kiểm định Khoa học Validated MVP (5 Trụ cột)
        self.tab_validated = self._build_validated_mvp_tab()
        self.tabs.addTab(self.tab_validated, get_icon("shield-check", color=ACCENT, size=16), "Bằng chứng Thực nghiệm Validated MVP")

        main_layout.addWidget(self.tabs)

        self.refresh_report()
        self._load_cached_validation_metrics()

    # =========================================================================
    # TAB 1: AUDIT & INCIDENT LOGS
    # =========================================================================
    def _build_audit_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(14)

        # 1. Action bar
        act_card = QFrame()
        act_card.setStyleSheet(f"background-color: {BG_SURFACE_ELEVATED}; border: 1px solid {BORDER}; border-radius: 8px;")
        act_layout = QHBoxLayout(act_card)
        act_layout.setContentsMargins(16, 10, 16, 10)
        act_layout.setSpacing(12)

        lbl_t = QLabel("BÁO CÁO KIỂM TOÁN AN NINH DỮ LIỆU & RỦI RO HỆ THỐNG")
        lbl_t.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {TEXT_PRIMARY};")
        act_layout.addWidget(lbl_t)
        act_layout.addStretch()

        self.btn_export_md = QPushButton("Xuất báo cáo Markdown")
        self.btn_export_md.setIcon(get_icon("download", color="#FFFFFF", size=16))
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

        self.btn_refresh = QPushButton("Tải lại số liệu")
        self.btn_refresh.setIcon(get_icon("refresh-cw", color=TEXT_PRIMARY, size=16))
        self.btn_refresh.clicked.connect(self.refresh_report)
        act_layout.addWidget(self.btn_refresh)
        layout.addWidget(act_card)

        # 2. KPI row
        kpi_box = QHBoxLayout()
        kpi_box.setSpacing(12)
        self.c_total = MetricCard("Tổng sự kiện kiểm toán", "0", "Thời gian thực", PRIMARY)
        self.c_alerts = MetricCard("Tổng sự cố bảo mật", "0", "Quy tắc R01-R11", WARNING)
        self.c_handled = MetricCard("Sự cố đã khắc phục", "0", "Xử lý thành công", SUCCESS)
        self.c_fp = MetricCard("Báo động giả", "0", "False Positives", TEXT_MUTED)

        kpi_box.addWidget(self.c_total)
        kpi_box.addWidget(self.c_alerts)
        kpi_box.addWidget(self.c_handled)
        kpi_box.addWidget(self.c_fp)
        layout.addLayout(kpi_box)

        # 3. Report Preview Browser
        prev_card = QFrame()
        prev_card.setStyleSheet(f"background-color: {BG_SURFACE_ELEVATED}; border: 1px solid {BORDER}; border-radius: 8px;")
        prev_layout = QVBoxLayout(prev_card)
        prev_layout.setContentsMargins(16, 12, 16, 12)
        prev_layout.setSpacing(8)

        lbl_prev = QLabel("XEM TRƯỚC BẢN KIỂM TOÁN TỔNG HỢP (EXECUTIVE SECURITY SUMMARY)")
        lbl_prev.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {TEXT_PRIMARY};")
        prev_layout.addWidget(lbl_prev)

        self.txt_preview = QTextBrowser()
        self.txt_preview.setStyleSheet(f"background-color: #0D1828; border: 1px solid {BORDER}; border-radius: 6px; padding: 14px; font-size: 13px; color: {TEXT_PRIMARY};")
        prev_layout.addWidget(self.txt_preview)
        layout.addWidget(prev_card)

        return w

    # =========================================================================
    # TAB 2: VALIDATED MVP SCIENTIFIC VERIFICATION SUITE
    # =========================================================================
    def _build_validated_mvp_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(12)

        # 1. Action Header Card
        hdr_card = QFrame()
        hdr_card.setStyleSheet(f"background-color: {BG_SURFACE_ELEVATED}; border: 1px solid {BORDER}; border-radius: 8px;")
        hdr_layout = QVBoxLayout(hdr_card)
        hdr_layout.setContentsMargins(16, 12, 16, 12)
        hdr_layout.setSpacing(10)

        top_row = QHBoxLayout()
        v_title_box = QVBoxLayout()
        lbl_v_title = QLabel("HỆ THỐNG KIỂM ĐỊNH THỰC NGHIỆM CHUẨN VALIDATED MVP (5 TRỤ CỘT)")
        lbl_v_title.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {ACCENT};")
        lbl_v_sub = QLabel("Kiểm chứng định lượng khoa học: Nhận diện PII, Học máy UEBA, SLA Máy trạm, Chịu tải đột biến và Toàn vẹn SHA-256.")
        lbl_v_sub.setStyleSheet(f"font-size: 12px; color: {TEXT_SECONDARY};")
        v_title_box.addWidget(lbl_v_title)
        v_title_box.addWidget(lbl_v_sub)
        top_row.addLayout(v_title_box)
        top_row.addStretch()

        self.btn_run_val = QPushButton("Chạy Kiểm định Toàn diện (Run Suite)")
        self.btn_run_val.setIcon(get_icon("zap", color="#FFFFFF", size=16))
        self.btn_run_val.clicked.connect(self._run_validation_suite)
        self.btn_run_val.setStyleSheet(f"""
            QPushButton {{
                background-color: {PRIMARY};
                color: #FFFFFF;
                font-size: 13px;
                font-weight: 700;
                border-radius: 6px;
                padding: 8px 18px;
            }}
            QPushButton:hover {{
                background-color: #2563EB;
            }}
            QPushButton:disabled {{
                background-color: #374151;
                color: #9CA3AF;
            }}
        """)
        top_row.addWidget(self.btn_run_val)

        self.btn_export_val_md = QPushButton("Xuất Báo cáo MD")
        self.btn_export_val_md.setIcon(get_icon("download", color=TEXT_PRIMARY, size=16))
        self.btn_export_val_md.clicked.connect(self._export_validated_report)
        self.btn_export_val_md.setStyleSheet(f"""
            QPushButton {{
                background-color: #1E293B;
                color: {TEXT_PRIMARY};
                border: 1px solid {BORDER};
                border-radius: 6px;
                padding: 8px 14px;
                font-weight: 600;
            }}
            QPushButton:hover {{
                background-color: #334155;
            }}
        """)
        top_row.addWidget(self.btn_export_val_md)
        hdr_layout.addLayout(top_row)

        # Progress bar & live status
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(True)
        self.progress_bar.setStyleSheet(f"""
            QProgressBar {{
                background-color: #0D1828;
                border: 1px solid {BORDER};
                border-radius: 6px;
                text-align: center;
                color: #FFFFFF;
                font-weight: 600;
                height: 18px;
            }}
            QProgressBar::chunk {{
                background-color: {ACCENT};
                border-radius: 5px;
            }}
        """)
        self.progress_bar.setVisible(False)
        hdr_layout.addWidget(self.progress_bar)

        self.lbl_val_status = QLabel("")
        self.lbl_val_status.setStyleSheet(f"font-size: 12px; font-weight: 600; color: {ACCENT};")
        self.lbl_val_status.setVisible(False)
        hdr_layout.addWidget(self.lbl_val_status)

        layout.addWidget(hdr_card)

        # 2. Executive Status Banner (Khởi tạo ở trạng thái NOT TESTED trung thực)
        self.banner_verdict = QFrame()
        self.banner_verdict.setStyleSheet(f"""
            QFrame {{
                background-color: #172337;
                border: 1px solid {BORDER};
                border-radius: 8px;
                padding: 10px;
            }}
        """)
        banner_layout = QHBoxLayout(self.banner_verdict)
        banner_layout.setContentsMargins(14, 8, 14, 8)
        self.lbl_banner_text = QLabel("TRẠNG THÁI: NOT TESTED — Chưa có dữ liệu kiểm định thực nghiệm")
        self.lbl_banner_text.setStyleSheet("font-size: 13px; font-weight: 700; color: #FFFFFF;")
        banner_layout.addWidget(self.lbl_banner_text)
        banner_layout.addStretch()
        self.lbl_banner_meta = QLabel("Nhấn 'Chạy Kiểm định Toàn diện' để đo đạc thực tế")
        self.lbl_banner_meta.setStyleSheet(f"font-size: 12px; color: {TEXT_SECONDARY};")
        banner_layout.addWidget(self.lbl_banner_meta)
        layout.addWidget(self.banner_verdict)

        # 3. 5-Pillar Scorecard Grid (Mặc định NOT TESTED, không giả lập số đẹp)
        grid_card = QFrame()
        grid_card.setStyleSheet(f"background-color: {BG_SURFACE_ELEVATED}; border: 1px solid {BORDER}; border-radius: 8px;")
        grid_layout = QGridLayout(grid_card)
        grid_layout.setContentsMargins(14, 12, 14, 12)
        grid_layout.setSpacing(12)

        self.card_p1 = MetricCard("Trụ cột 1: PII & Hard Neg", "NOT TESTED", "Chưa có dữ liệu kiểm định", TEXT_MUTED)
        self.card_p2 = MetricCard("Trụ cột 2: UEBA Isolation Forest", "NOT TESTED", "Chưa có dữ liệu kiểm định", TEXT_MUTED)
        self.card_p3 = MetricCard("Trụ cột 3: SLA Endpoint", "NOT TESTED", "Chưa có dữ liệu kiểm định", TEXT_MUTED)
        self.card_p4 = MetricCard("Trụ cột 4: Chịu tải & Biên", "NOT TESTED", "Chưa có dữ liệu kiểm định", TEXT_MUTED)
        self.card_p5 = MetricCard("Trụ cột 5: HITL & Toàn vẹn", "NOT TESTED", "Chưa có dữ liệu kiểm định", TEXT_MUTED)

        grid_layout.addWidget(self.card_p1, 0, 0)
        grid_layout.addWidget(self.card_p2, 0, 1)
        grid_layout.addWidget(self.card_p3, 0, 2)
        grid_layout.addWidget(self.card_p4, 1, 0)
        grid_layout.addWidget(self.card_p5, 1, 1)

        # Summary box in grid position (1, 2)
        box_summary = QFrame()
        box_summary.setStyleSheet("background-color: #0D1828; border: 1px solid #2A3A52; border-radius: 6px; padding: 10px;")
        bs_layout = QVBoxLayout(box_summary)
        bs_layout.setContentsMargins(10, 8, 10, 8)
        bs_layout.setSpacing(4)
        lbl_s_title = QLabel("TRẠNG THÁI NGHIỆM THU")
        lbl_s_title.setStyleSheet(f"font-size: 11px; font-weight: 700; color: {TEXT_MUTED};")
        self.lbl_s_verdict = QLabel("NOT TESTED")
        self.lbl_s_verdict.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {TEXT_MUTED};")
        self.lbl_s_desc = QLabel("Cần thực thi kiểm định thực nghiệm trước khi công bố kết quả.")
        self.lbl_s_desc.setWordWrap(True)
        self.lbl_s_desc.setStyleSheet(f"font-size: 11px; color: {TEXT_SECONDARY};")
        bs_layout.addWidget(lbl_s_title)
        bs_layout.addWidget(self.lbl_s_verdict)
        bs_layout.addWidget(self.lbl_s_desc)
        grid_layout.addWidget(box_summary, 1, 2)

        layout.addWidget(grid_card)

        # 4. Detailed Scientific Report Preview
        rep_card = QFrame()
        rep_card.setStyleSheet(f"background-color: {BG_SURFACE_ELEVATED}; border: 1px solid {BORDER}; border-radius: 8px;")
        rep_layout = QVBoxLayout(rep_card)
        rep_layout.setContentsMargins(16, 12, 16, 12)
        rep_layout.setSpacing(8)

        lbl_rep_title = QLabel("BẢNG DỮ LIỆU ĐỊNH LƯỢNG & BÁO CÁO KHOA HỌC (VALIDATED_MVP_REPORT.md)")
        lbl_rep_title.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {TEXT_PRIMARY};")
        rep_layout.addWidget(lbl_rep_title)

        self.txt_val_report = QTextBrowser()
        self.txt_val_report.setStyleSheet(f"background-color: #0D1828; border: 1px solid {BORDER}; border-radius: 6px; padding: 14px; font-size: 13px; color: {TEXT_PRIMARY};")
        rep_layout.addWidget(self.txt_val_report)
        layout.addWidget(rep_card)

        return w

    # =========================================================================
    # LOGIC & WORKER EVENT HANDLERS
    # =========================================================================
    def _run_validation_suite(self):
        """Khởi động luồng chạy kiểm định 5 trụ cột bất đồng bộ."""
        self.btn_run_val.setEnabled(False)
        self.progress_bar.setVisible(True)
        self.progress_bar.setValue(0)
        self.lbl_val_status.setVisible(True)
        self.lbl_val_status.setText("Bắt đầu khởi chạy bộ kiểm định Validated MVP...")

        self._val_worker = ValidationWorker(parent=self)
        self._val_worker.progress.connect(self._on_val_progress)
        self._val_worker.finished.connect(self._on_val_finished)
        self._val_worker.error.connect(self._on_val_error)
        self._val_worker.start()

    def _on_val_progress(self, pct: int, msg: str):
        self.progress_bar.setValue(pct)
        self.lbl_val_status.setText(f"[{pct}%] {msg}")

    def _on_val_finished(self, results: Dict[str, Any]):
        self.progress_bar.setValue(100)
        self.btn_run_val.setEnabled(True)

        self._apply_scorecard_metrics(results)
        self._load_cached_validation_metrics()

        sc = results.get("summary_scorecard", {})
        passed = sc.get("passed_pillars", 0)
        total = sc.get("total_pillars", 5)
        is_pass = sc.get("status") == "PASS"

        if is_pass:
            self.lbl_val_status.setText(f"Kiểm định hoàn tất: PASS ({passed}/{total} trụ cột đạt ngưỡng SLA)")
            QMessageBox.information(
                self,
                "Kiểm định Hoàn tất (PASS)",
                f"Toàn bộ {passed}/{total} trụ cột kiểm định mô phỏng & hồi quy đều ĐẠT ngưỡng SLA.",
            )
        else:
            self.lbl_val_status.setText(f"Kiểm định hoàn tất: FAIL ({passed}/{total} trụ cột đạt ngưỡng SLA)")
            QMessageBox.warning(
                self,
                "Kiểm định Chưa đạt Toàn bộ (FAIL)",
                f"Có {total - passed}/{total} trụ cột CHƯA ĐẠT ngưỡng SLA đã công bố.\n"
                "Vui lòng xem chi tiết chỉ số chưa đạt trong bảng báo cáo bên dưới.",
            )

    def _on_val_error(self, err_msg: str):
        self.btn_run_val.setEnabled(True)
        self.lbl_val_status.setText(f"Lỗi trong quá trình kiểm định: {err_msg}")
        QMessageBox.critical(self, "Lỗi Kiểm định", f"Đã xảy ra lỗi khi chạy kiểm định:\n{err_msg}")

    def _reset_not_tested_state(self):
        """Hiển thị trạng thái NOT TESTED trung thực khi chưa có kết quả kiểm định."""
        self.banner_verdict.setStyleSheet(
            f"QFrame {{ background-color: #172337; border: 1px solid {BORDER}; border-radius: 8px; padding: 10px; }}"
        )
        self.lbl_banner_text.setText("TRẠNG THÁI: NOT TESTED — Chưa có dữ liệu kiểm định thực nghiệm")
        self.lbl_banner_meta.setText("Nhấn 'Chạy Kiểm định Toàn diện' để đo đạc thực tế")
        self.lbl_s_verdict.setText("NOT TESTED")
        self.lbl_s_verdict.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {TEXT_MUTED};")
        self.lbl_s_desc.setText("Cần thực thi kiểm định thực nghiệm trước khi công bố kết quả.")
        for card in (self.card_p1, self.card_p2, self.card_p3, self.card_p4, self.card_p5):
            card.set_accent_color(TEXT_MUTED)
            card.set_value("NOT TESTED", "Chưa có dữ liệu kiểm định")

    def _load_cached_validation_metrics(self):
        """Nạp dữ liệu từ data/eval/validated_mvp_metrics.json và VALIDATED_MVP_REPORT.md đã lưu."""
        from shared.paths import get_eval_dir
        eval_dir = get_eval_dir()
        json_path = eval_dir / "validated_mvp_metrics.json"
        if json_path.exists():
            try:
                metrics = json.loads(json_path.read_text(encoding="utf-8"))
                self._apply_scorecard_metrics(metrics)
            except Exception:
                self._reset_not_tested_state()
        else:
            self._reset_not_tested_state()

        rep_path = eval_dir / "VALIDATED_MVP_REPORT.md"
        if rep_path.exists():
            try:
                content = rep_path.read_text(encoding="utf-8")
                self.txt_val_report.setMarkdown(content)
            except Exception:
                pass
        else:
            self.txt_val_report.setPlainText("Chưa có báo cáo kiểm định. Nhấn 'Chạy Kiểm định Toàn diện' để thực thi.")

    def _apply_scorecard_metrics(self, data: Dict[str, Any]):
        """Cập nhật các thẻ KPI dựa trên kết quả kiểm định thực tế (PASS / FAIL / NOT TESTED)."""
        sc = data.get("summary_scorecard")
        if not sc:
            self._reset_not_tested_state()
            return

        p1 = data.get("pillar1_detection", {}).get("overall", {})
        p2 = data.get("pillar2_ueba", {})
        p3 = data.get("pillar3_sla", {})
        p4 = data.get("pillar4_stress_resilience", {})
        p5 = data.get("pillar5_hitl_integrity", {}).get("quarantine_workflow", {})
        meta = data.get("meta", {})

        passed = int(sc.get("passed_pillars", 0))
        total = int(sc.get("total_pillars", 5))
        pct = float(sc.get("compliance_percent", 0.0))
        is_pass = (passed == total and total > 0)
        status_label = "PASS" if is_pass else "FAIL"

        if is_pass:
            self.banner_verdict.setStyleSheet(
                f"QFrame {{ background-color: {SUCCESS_BG}; border: 1px solid {SUCCESS}; border-radius: 8px; padding: 10px; }}"
            )
            self.lbl_s_verdict.setText("PASS (ĐẠT NGƯỠNG SLA)")
            self.lbl_s_verdict.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {SUCCESS};")
            self.lbl_s_desc.setText("Toàn bộ 5 trụ cột kiểm định mô phỏng & hồi quy đều đạt chuẩn.")
        else:
            self.banner_verdict.setStyleSheet(
                f"QFrame {{ background-color: #2B171D; border: 1px solid {CRITICAL}; border-radius: 8px; padding: 10px; }}"
            )
            self.lbl_s_verdict.setText(f"FAIL ({passed}/{total} ĐẠT)")
            self.lbl_s_verdict.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {CRITICAL};")
            self.lbl_s_desc.setText("Có ít nhất một tiêu chí SLA chưa đạt ngưỡng công bố. Cần tối ưu hoặc kiểm tra lại.")

        self.lbl_banner_text.setText(f"TRẠNG THÁI: {status_label} ({passed}/{total} TRỤ CỘT ĐẠT - {pct:.1f}%)")
        if meta:
            self.lbl_banner_meta.setText(
                f"Đo lúc: {meta.get('timestamp', 'N/A')} | Python {meta.get('python_version', '')} | Dữ liệu mô phỏng/hồi quy"
            )

        p1_ok = bool(sc.get("p1_detector_robustness", False))
        p2_ok = bool(sc.get("p2_ueba_machine_learning", False))
        p3_ok = bool(sc.get("p3_endpoint_resource_sla", False))
        p4_ok = bool(sc.get("p4_concurrency_resilience", False))
        p5_ok = bool(sc.get("p5_hitl_data_integrity", False))

        if p1:
            f1 = float(p1.get("f1_score", 0.0))
            fpr = float(p1.get("fp_rate_on_hard_negatives", 0.0))
            self.card_p1.set_accent_color(SUCCESS if p1_ok else CRITICAL)
            self.card_p1.set_value(f"F1 = {f1:.1%}", f"{'PASS' if p1_ok else 'FAIL'} | FPR: {fpr:.1%} (500 mẫu âm)")

        if p2:
            cls2 = p2.get("classification_at_threshold_60", {})
            auc = float(cls2.get("roc_auc", 0.0))
            rec = float(cls2.get("recall", 0.0))
            gap = p2.get("sla_check", {}).get("score_separation_gap", 0)
            self.card_p2.set_accent_color(SUCCESS if p2_ok else CRITICAL)
            self.card_p2.set_value(f"ROC-AUC = {auc:.3f}", f"{'PASS' if p2_ok else 'FAIL'} | Recall {rec:.0%} | Gap +{gap}")

        if p3:
            e2e = float(p3.get("latencies_ms", {}).get("end_to_end_pipeline_avg_ms", 0.0))
            res_u = p3.get("resource_utilization", {})
            ram = float(res_u.get("ram_footprint_mb", 0.0))
            cpu = float(res_u.get("idle_cpu_percent", 0.0))
            self.card_p3.set_accent_color(SUCCESS if p3_ok else CRITICAL)
            self.card_p3.set_value(f"{e2e:.1f} ms E2E", f"{'PASS' if p3_ok else 'FAIL'} | RAM {ram:.1f} MB | CPU {cpu:.1f}%")

        if p4:
            bc = p4.get("burst_concurrency", {})
            eps = float(bc.get("burst_throughput_events_per_sec", 0.0))
            locks = int(bc.get("database_is_locked_occurrences", 0))
            self.card_p4.set_accent_color(SUCCESS if p4_ok else CRITICAL)
            self.card_p4.set_value(f"{eps:.0f} EPS", f"{'PASS' if p4_ok else 'FAIL'} | {locks} Lỗi Khóa DB")

        if p5:
            match = bool(p5.get("bit_for_bit_hash_match", False))
            self.card_p5.set_accent_color(SUCCESS if p5_ok else CRITICAL)
            self.card_p5.set_value(
                "SHA-256: 100%" if match else "SHA-256: LỖI",
                f"{'PASS' if p5_ok else 'FAIL'} | Chu trình HITL & Hash khôi phục",
            )

    def _export_validated_report(self):
        from shared.paths import get_eval_dir
        src_path = get_eval_dir() / "VALIDATED_MVP_REPORT.md"
        if not src_path.exists():
            QMessageBox.warning(self, "Chưa có báo cáo", "Chưa có báo cáo kiểm định. Hãy nhấn 'Chạy Kiểm định Toàn diện' trước.")
            return

        dest, _ = QFileDialog.getSaveFileName(self, "Lưu Báo cáo Kiểm định Validated MVP", "VALIDATED_MVP_REPORT.md", "Markdown (*.md)")
        if dest:
            dest_p = Path(dest)
            dest_p.write_text(src_path.read_text(encoding="utf-8"), encoding="utf-8")
            QMessageBox.information(self, "Thành công", f"Đã xuất báo cáo thực nghiệm thành công:\n{dest}")

    # =========================================================================
    # REFRESH REPORT & AUDIT TAB METHODS
    # =========================================================================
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

        rules = self.db.get_alerts_by_rule()
        rule_rows_html = "".join([f"<li><code>{r['rule']}</code>: <b>{r['count']}</b> sự cố</li>" for r in rules]) or "<li>Chưa có sự cố nào</li>"

        report_html = f"""
        <h2 style="color: #22D3EE; margin-bottom: 2px;">BÁO CÁO TỔNG KẾT AN NINH DỮ LIỆU & PHÒNG NGỪA RỦI RO</h2>
        <p style="color: #93A4BA; margin-top: 0;"><b>Hệ thống:</b> Sentinel DLP & Threat Defense v2.1 | <b>Thời điểm tạo:</b> {time.strftime('%H:%M:%S ngày %d/%m/%Y')}</p>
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
**Hệ thống:** Sentinel DLP & Threat Defense v2.1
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
