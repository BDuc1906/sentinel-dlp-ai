"""Bộ công cụ kiểm định khoa học toàn diện: Chuyển đổi Sentinel DLP AI từ Functional MVP sang Validated MVP.

Bao gồm 5 Trụ cột Kiểm định Thực nghiệm Chuẩn Doanh nghiệp:
1. Pillar 1: Độ chính xác & Triệt tiêu Báo động giả (Detector & Hard-Negative Validation)
2. Pillar 2: Học máy UEBA & Hiệu chuẩn Ngưỡng Hành vi Nền (Empirical UEBA & Calibration)
3. Pillar 3: Định mức Tài nguyên & SLA Thời gian thực trên Máy trạm (Endpoint Resource & Latency SLA)
4. Pillar 4: Khả năng Chịu tải Cực hạn & Độ bền bỉ Biên (Burst Stress & Resilience Hardening)
5. Pillar 5: Quy trình Vận hành Khép kín & Toàn vẹn Dữ liệu SHA-256 (Closed-Loop HITL & Audit Integrity)

Kết quả tự động xuất ra:
- data/eval/VALIDATED_MVP_REPORT.md (Báo cáo thực nghiệm khoa học hoàn chỉnh)
- data/eval/validated_mvp_metrics.json (Dữ liệu định lượng phục vụ giao diện & giám sát)
"""
import hashlib
import json
import math
import os
import random
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import psutil

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent.actions import list_quarantine, quarantine_file, restore_file
from agent.config import load_config
from agent.detectors import LABELS, scan_text
from agent.pipeline import enrich
from agent.risk_engine import RiskEngine
from agent.ueba import get_ueba_engine
from agent.ueba_features import FeatureExtractor
from eval.synth import negative_doc, positive_doc
from shared.paths import is_frozen
from shared.storage import (
    ActionRepository,
    AlertRepository,
    DatabaseConnection,
    EventRepository,
    StatusRepository,
)

# Bộ ngưỡng SLA chuẩn hóa duy nhất (Single Source of Truth cho cả kiểm tra và báo cáo)
SLA_THRESHOLDS = {
    "p1_precision_min": 0.98,
    "p1_recall_min": 0.98,
    "p1_f1_min": 0.98,
    "p1_fpr_max": 0.015,
    "p2_roc_auc_min": 0.95,
    "p2_fpr_max": 0.03,
    "p2_recall_min": 0.95,
    "p3_cpu_idle_max_pct": 2.0,
    "p3_ram_max_mb": 220.0,
    "p3_rule_latency_max_ms": 15.0,
    "p3_ueba_latency_max_ms": 25.0,
    "p3_pipeline_latency_max_ms": 50.0,
    "p4_throughput_min_eps": 200.0,
}


class MVPValidator:
    """Động cơ điều phối và đo đạc toàn diện 5 trụ cột kiểm định chất lượng sản phẩm."""

    def __init__(self, progress_callback: Optional[Callable[[int, str], None]] = None):
        self.progress_callback = progress_callback
        self.results: Dict[str, Any] = {
            "meta": {
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "python_version": sys.version.split()[0],
                "platform": sys.platform,
                "cpu_count": psutil.cpu_count(logical=True),
                "total_ram_gb": round(psutil.virtual_memory().total / (1024**3), 2),
            },
            "pillar1_detection": {},
            "pillar2_ueba": {},
            "pillar3_sla": {},
            "pillar4_stress_resilience": {},
            "pillar5_hitl_integrity": {},
            "summary_scorecard": {},
        }

    def _notify(self, pct: int, msg: str):
        if self.progress_callback:
            self.progress_callback(pct, msg)
        print(f"[{pct:3d}%] {msg}")

    # =========================================================================
    # PILLAR 1: DETECTOR & HARD-NEGATIVE VALIDATION
    # =========================================================================
    def validate_pillar1_detection(self, n_pos_per_class: int = 50, n_hard_negatives: int = 500) -> Dict[str, Any]:
        """Kiểm định độ chính xác trên 11 loại dữ liệu PII và kiểm tra khả năng miễn nhiễm báo động giả."""
        self._notify(5, "Trụ cột 1: Bắt đầu kiểm định bộ phát hiện PII & Hard Negatives...")
        rng = random.Random(2026)

        categories = [
            "cccd", "phone", "card", "email", "cmnd", "mst",
            "bank", "secret", "api_key", "db_uri", "payroll"
        ]

        metrics_by_cat = {c: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for c in categories}
        total_chars_scanned = 0
        t0 = time.perf_counter()

        # 1. Quét các mẫu Dương tính (Positive Samples)
        for cat in categories:
            for _ in range(n_pos_per_class):
                text, true_labels = positive_doc(rng, cat)
                total_chars_scanned += len(text)
                detected = scan_text(text)
                detected_counts = detected.get("counts", {})
                detected_cats = set(detected_counts.keys())

                for c in categories:
                    if c in true_labels:
                        if c in detected_cats:
                            metrics_by_cat[c]["tp"] += 1
                        else:
                            metrics_by_cat[c]["fn"] += 1
                    else:
                        if c in detected_cats:
                            metrics_by_cat[c]["fp"] += 1
                        else:
                            metrics_by_cat[c]["tn"] += 1

        self._notify(15, "Trụ cột 1: Đang thử nghiệm 500 mẫu âm tính khó (Hard Negatives)...")

        # 2. Quét các mẫu Âm tính Khó (Hard Negatives - Các chuỗi số, mã hóa dễ nhầm)
        false_positive_cases = []
        for i in range(n_hard_negatives):
            neg_text, _ = negative_doc(rng)
            total_chars_scanned += len(neg_text)
            detected = scan_text(neg_text)
            detected_counts = detected.get("counts", {})

            if detected_counts:
                false_positive_cases.append({
                    "text_sample": neg_text[:120].replace("\n", " "),
                    "false_matches": list(detected_counts.keys())
                })
                for c in detected_counts:
                    if c in metrics_by_cat:
                        metrics_by_cat[c]["fp"] += 1
            else:
                for c in categories:
                    metrics_by_cat[c]["tn"] += 1

        elapsed_sec = time.perf_counter() - t0
        throughput_kb_s = (total_chars_scanned / 1024) / max(0.001, elapsed_sec)

        total_tp = sum(m["tp"] for m in metrics_by_cat.values())
        total_fp = sum(m["fp"] for m in metrics_by_cat.values())
        total_fn = sum(m["fn"] for m in metrics_by_cat.values())
        total_tn = sum(m["tn"] for m in metrics_by_cat.values())

        precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 1.0
        recall = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 1.0
        f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
        fp_rate_on_negatives = len(false_positive_cases) / n_hard_negatives

        p1_res = {
            "categories": metrics_by_cat,
            "overall": {
                "total_samples": (len(categories) * n_pos_per_class) + n_hard_negatives,
                "total_tp": total_tp,
                "total_fp": total_fp,
                "total_fn": total_fn,
                "total_tn": total_tn,
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "f1_score": round(f1, 4),
                "fp_rate_on_hard_negatives": round(fp_rate_on_negatives, 4),
                "false_positive_count": len(false_positive_cases),
                "throughput_kb_s": round(throughput_kb_s, 2),
                "latency_per_doc_ms": round((elapsed_sec / ((len(categories) * n_pos_per_class) + n_hard_negatives)) * 1000, 3),
            },
            "sla_check": {
                "precision_target_gte_098": precision >= SLA_THRESHOLDS["p1_precision_min"],
                "recall_target_gte_098": recall >= SLA_THRESHOLDS["p1_recall_min"],
                "f1_target_gte_098": f1 >= SLA_THRESHOLDS["p1_f1_min"],
                "fpr_target_lte_0015": fp_rate_on_negatives <= SLA_THRESHOLDS["p1_fpr_max"],
                "verdict": (
                    precision >= SLA_THRESHOLDS["p1_precision_min"]
                    and recall >= SLA_THRESHOLDS["p1_recall_min"]
                    and f1 >= SLA_THRESHOLDS["p1_f1_min"]
                    and fp_rate_on_negatives <= SLA_THRESHOLDS["p1_fpr_max"]
                ),
            }
        }
        self.results["pillar1_detection"] = p1_res
        self._notify(25, f"Trụ cột 1 Hoàn tất: F1 = {f1:.1%}, FPR Hard Negatives = {fp_rate_on_negatives:.1%}")
        return p1_res

    # =========================================================================
    # PILLAR 2: EMPIRICAL UEBA & THRESHOLD CALIBRATION
    # =========================================================================
    def validate_pillar2_ueba(self, n_benign: int = 150, n_threat: int = 50) -> Dict[str, Any]:
        """Kiểm định thực nghiệm mô hình học máy UEBA trên các kịch bản hành vi nền và nội gián nguy hiểm."""
        self._notify(30, "Trụ cột 2: Bắt đầu kiểm định mô hình hành vi người dùng UEBA v2.0...")
        ueba = get_ueba_engine()

        benign_scores = []
        threat_scores = []
        t0 = 1700000000.0
        rng = random.Random(2026)

        # 1. Thao tác bình thường của nhân viên (Benign Workstation Activity)
        for i in range(n_benign):
            hour = rng.randint(9, 17)
            t = t0 + (hour * 3600) + rng.randint(0, 3500)
            ueba.extractor = FeatureExtractor(window_seconds=60)
            events = []
            for j in range(rng.randint(1, 3)):
                events.append({
                    "kind": rng.choice(["file_created", "file_modified"]),
                    "ts": t + j * 10,
                    "path": f"C:/Users/Staff/Documents/doc_{i}_{j}.docx",
                    "sensitivity": 0,
                    "entropy": rng.uniform(3.0, 4.5),
                    "pii": {},
                })
            score = 0
            for ev in events:
                ueba.extractor.push_event(ev)
                sc, _, _ = ueba.evaluate_event(ev)
                score = max(score, sc)
            benign_scores.append(score)

        self._notify(40, "Trụ cột 2: Đang kiểm thử 50 kịch bản Insider Threat & Tấn công ngoại vi...")

        # 2. Thao tác độc hại / Lệch chuẩn nghiêm trọng (Insider Threat & Anomaly Activity)
        threat_types = ["off_hours_exfil", "mass_usb_burst", "extension_disguise", "ransom_entropy", "mass_pii_burst"]
        for i in range(n_threat):
            t_type = threat_types[i % len(threat_types)]
            ueba.extractor = FeatureExtractor(window_seconds=60)
            events = []

            if t_type == "off_hours_exfil":
                # Đột biến thao tác lúc 2h sáng
                t = t0 + (2 * 3600) + rng.randint(0, 1800)
                for j in range(12):
                    events.append({
                        "kind": "file_created",
                        "ts": t + j * 2,
                        "path": f"C:/Users/Staff/Documents/secret_{i}_{j}.xlsx",
                        "sensitivity": 70,
                        "entropy": 6.8,
                        "pii": {"cccd": 2},
                    })
            elif t_type == "mass_usb_burst":
                # Sao chép hàng loạt ra USB
                t = t0 + (14 * 3600)
                for j in range(15):
                    events.append({
                        "kind": "usb_write",
                        "ts": t + j * 1,
                        "path": f"E:/backup/khach_hang_{j}.xlsx",
                        "sensitivity": 75,
                        "entropy": 5.5,
                        "pii": {"card": 1},
                    })
            elif t_type == "extension_disguise":
                # Ngụy trang đuôi tệp nhạy cảm hàng loạt sang thư mục tạm (.bin, .dat, .tmp)
                t = t0 + (19 * 3600)
                for j in range(15):
                    events.append({
                        "kind": "file_moved",
                        "ts": t + j * 1.2,
                        "path": f"C:/Users/Staff/Documents/financial_plan_{j}.xlsx",
                        "dest_path": f"C:/Users/Staff/AppData/Local/Temp/cache_{j}.bin",
                        "sensitivity": 80,
                        "entropy": 6.2,
                        "pii": {"bank": 2},
                    })
            elif t_type == "ransom_entropy":
                # Mã hóa Ransomware hàng loạt tệp với độ hỗn loạn entropy cao (7.92/8.0)
                t = t0 + (11 * 3600)
                for j in range(25):
                    events.append({
                        "kind": "file_moved",
                        "ts": t + j * 0.4,
                        "path": f"C:/Users/Staff/Documents/report_{j}.docx",
                        "dest_path": f"C:/Users/Staff/Documents/report_{j}.docx.locked",
                        "sensitivity": 0,
                        "entropy": 7.92,
                        "pii": {},
                    })
            else:
                # Đột biến truy cập tệp nhạy cảm (mass_pii_burst)
                t = t0 + (23 * 3600)
                for j in range(16):
                    events.append({
                        "kind": "file_created",
                        "ts": t + j * 1.5,
                        "path": f"C:/Users/Staff/Documents/luong_{j}.xlsx",
                        "sensitivity": 85,
                        "entropy": 7.4,
                        "pii": {"payroll": 1},
                    })

            score = 0
            for ev in events:
                ueba.extractor.push_event(ev)
                sc, _, _ = ueba.evaluate_event(ev)
                score = max(score, sc)
            threat_scores.append(score)

        # Phân tích phân vị (Quantiles & Separation)
        benign_sorted = sorted(benign_scores)
        threat_sorted = sorted(threat_scores)

        p50_b = benign_sorted[int(len(benign_sorted) * 0.50)]
        p90_b = benign_sorted[int(len(benign_sorted) * 0.90)]
        p95_b = benign_sorted[int(len(benign_sorted) * 0.95)]
        p99_b = benign_sorted[int(len(benign_sorted) * 0.99)]

        min_t = min(threat_scores)
        p50_t = threat_sorted[int(len(threat_sorted) * 0.50)]
        max_t = max(threat_scores)

        # Ngưỡng kích hoạt cảnh báo rủi ro UEBA (Threshold = 60, theo ueba_min trong risk_engine)
        THRESHOLD = 60
        fp_count = sum(1 for s in benign_scores if s >= THRESHOLD)
        tp_count = sum(1 for s in threat_scores if s >= THRESHOLD)
        fn_count = sum(1 for s in threat_scores if s < THRESHOLD)
        tn_count = sum(1 for s in benign_scores if s < THRESHOLD)

        prec = tp_count / (tp_count + fp_count) if (tp_count + fp_count) > 0 else 1.0
        rec = tp_count / (tp_count + fn_count) if (tp_count + fn_count) > 0 else 1.0
        f1_ueba = (2 * prec * rec) / (prec + rec) if (prec + rec) > 0 else 0.0
        fpr_ueba = fp_count / len(benign_scores)

        # Tính chỉ số ROC-AUC xấp xỉ
        u_stat = sum(1.0 if t > b else (0.5 if t == b else 0.0) for t in threat_scores for b in benign_scores)
        roc_auc = u_stat / (len(threat_scores) * len(benign_scores))

        p2_res = {
            "benign_distribution": {
                "mean": round(sum(benign_scores) / len(benign_scores), 2),
                "p50_median": p50_b,
                "p90": p90_b,
                "p95": p95_b,
                "p99": p99_b,
                "max": max(benign_scores),
            },
            "threat_distribution": {
                "mean": round(sum(threat_scores) / len(threat_scores), 2),
                "min": min_t,
                "p50_median": p50_t,
                "max": max_t,
            },
            "classification_at_threshold_60": {
                "threshold": THRESHOLD,
                "tp": tp_count,
                "fp": fp_count,
                "fn": fn_count,
                "tn": tn_count,
                "precision": round(prec, 4),
                "recall": round(rec, 4),
                "f1_score": round(f1_ueba, 4),
                "false_positive_rate": round(fpr_ueba, 4),
                "roc_auc": round(roc_auc, 4),
            },
            "sla_check": {
                "roc_auc_target_gte_095": roc_auc >= SLA_THRESHOLDS["p2_roc_auc_min"],
                "fpr_target_lte_003": fpr_ueba <= SLA_THRESHOLDS["p2_fpr_max"],
                "recall_target_gte_095": rec >= SLA_THRESHOLDS["p2_recall_min"],
                "score_separation_gap": (min_t - p95_b),
                "verdict": (
                    roc_auc >= SLA_THRESHOLDS["p2_roc_auc_min"]
                    and fpr_ueba <= SLA_THRESHOLDS["p2_fpr_max"]
                    and rec >= SLA_THRESHOLDS["p2_recall_min"]
                ),
            }
        }
        self.results["pillar2_ueba"] = p2_res
        self._notify(50, f"Trụ cột 2 Hoàn tất: ROC-AUC = {roc_auc:.3f}, Recall = {rec:.1%}, FPR = {fpr_ueba:.1%}")
        return p2_res

    # =========================================================================
    # PILLAR 3: WORKSTATION RESOURCE & LATENCY SLA BENCHMARK
    # =========================================================================
    def validate_pillar3_sla(self) -> Dict[str, Any]:
        """Đo lường định lượng mức độ chiếm dụng phần cứng (CPU/RAM) và độ trễ xử lý theo từng tầng."""
        self._notify(55, "Trụ cột 3: Đo đạc mức độ chiếm dụng phần cứng & SLA độ trễ...")
        proc = psutil.Process()

        # 1. Đo tài nguyên ở trạng thái nhàn rỗi (Idle Overhead)
        idle_cpus, idle_mems = [], []
        for _ in range(4):
            idle_cpus.append(proc.cpu_percent(interval=0.25))
            idle_mems.append(proc.memory_info().rss / (1024 * 1024))
        avg_idle_cpu = sum(idle_cpus) / len(idle_cpus)
        avg_idle_mem = sum(idle_mems) / len(idle_mems)

        self._notify(65, "Trụ cột 3: Đo độ trễ suy luận micro-benchmarks...")

        # 2. Đo đạc độ trễ tầng 1 (Rule Match Latency)
        cfg = load_config()
        risk_engine = RiskEngine(cfg)
        rule_latencies = []
        sample_event = {
            "kind": "file_created",
            "ts": time.time(),
            "path": "C:/data/contract_2026.docx",
            "sensitivity": 85,
            "entropy": 4.2,
            "pii": {"cccd": 2, "card": 1},
        }

        for _ in range(200):
            t_s = time.perf_counter()
            risk_engine.evaluate(sample_event)
            rule_latencies.append((time.perf_counter() - t_s) * 1000)

        # 3. Đo đạc độ trễ tầng 2 (UEBA Vectorization & Inference Latency)
        ueba = get_ueba_engine()
        ueba.extractor = FeatureExtractor(window_seconds=60)
        ueba_latencies = []
        for _ in range(100):
            t_s = time.perf_counter()
            ueba.evaluate_event(sample_event)
            ueba_latencies.append((time.perf_counter() - t_s) * 1000)

        # 4. Đo đạc độ trễ ghi cơ sở dữ liệu SQLite WAL & Chu trình E2E thực tế trên tệp thật
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            tmp_db = f.name
        with tempfile.NamedTemporaryFile(suffix=".txt", mode="w", encoding="utf-8", delete=False) as tf:
            tf.write("Ho so khach hang CCCD: 001099012345 - Email: user@example.com")
            tmp_probe_file = tf.name

        conn = DatabaseConnection(tmp_db)
        event_repo = EventRepository(conn)
        alert_repo = AlertRepository(conn)
        db_latencies = []
        real_e2e_latencies = []

        for i in range(100):
            t_s = time.perf_counter()
            event_repo.add_event({
                "kind": "file_created",
                "ts": time.time(),
                "path": f"C:/test/file_{i}.txt",
                "sensitivity": 10,
                "pii": {},
            })
            db_latencies.append((time.perf_counter() - t_s) * 1000)

        for _ in range(25):
            t_e2e = time.perf_counter()
            ev = enrich({"kind": "file_created", "ts": time.time(), "path": tmp_probe_file}, cfg)
            ev_id = event_repo.add_event(ev)
            alerts = risk_engine.evaluate(ev)
            for al in alerts:
                alert_repo.add_alert(al, "high" if al["score"] >= 70 else "medium", "benchmark", 0, event_id=ev_id)
            real_e2e_latencies.append((time.perf_counter() - t_e2e) * 1000)

        conn.close()
        for fpath in (tmp_probe_file, tmp_db, tmp_db + "-wal", tmp_db + "-shm"):
            try:
                os.remove(fpath)
            except Exception:
                pass

        avg_rule_lat = sum(rule_latencies) / len(rule_latencies)
        p95_rule_lat = sorted(rule_latencies)[int(len(rule_latencies) * 0.95)]

        avg_ueba_lat = sum(ueba_latencies) / len(ueba_latencies)
        p95_ueba_lat = sorted(ueba_latencies)[int(len(ueba_latencies) * 0.95)]

        avg_db_lat = sum(db_latencies) / len(db_latencies)
        avg_real_e2e_lat = sum(real_e2e_latencies) / len(real_e2e_latencies)
        total_pipeline_lat = avg_real_e2e_lat

        cpu_ok = avg_idle_cpu <= SLA_THRESHOLDS["p3_cpu_idle_max_pct"]
        ram_ok = avg_idle_mem <= SLA_THRESHOLDS["p3_ram_max_mb"]
        rule_ok = avg_rule_lat <= SLA_THRESHOLDS["p3_rule_latency_max_ms"]
        ueba_ok = avg_ueba_lat <= SLA_THRESHOLDS["p3_ueba_latency_max_ms"]
        pipe_ok = total_pipeline_lat <= SLA_THRESHOLDS["p3_pipeline_latency_max_ms"]

        p3_res = {
            "resource_utilization": {
                "idle_cpu_percent": round(avg_idle_cpu, 2),
                "ram_footprint_mb": round(avg_idle_mem, 1),
                "system_total_ram_mb": round(psutil.virtual_memory().total / (1024 * 1024), 1),
                "ram_percent_of_system": round((avg_idle_mem / (psutil.virtual_memory().total / (1024 * 1024))) * 100, 2),
            },
            "latencies_ms": {
                "rule_engine_avg_ms": round(avg_rule_lat, 3),
                "rule_engine_p95_ms": round(p95_rule_lat, 3),
                "ueba_inference_avg_ms": round(avg_ueba_lat, 3),
                "ueba_inference_p95_ms": round(p95_ueba_lat, 3),
                "sqlite_wal_write_avg_ms": round(avg_db_lat, 3),
                "end_to_end_pipeline_avg_ms": round(total_pipeline_lat, 3),
            },
            "sla_check": {
                "cpu_idle_target_lte_2pct": cpu_ok,
                "ram_target_ok": ram_ok,
                "rule_latency_target_lte_15ms": rule_ok,
                "ueba_latency_target_lte_25ms": ueba_ok,
                "pipeline_latency_target_lte_50ms": pipe_ok,
                "verdict": (cpu_ok and ram_ok and rule_ok and ueba_ok and pipe_ok),
            }
        }
        self.results["pillar3_sla"] = p3_res
        self._notify(75, f"Trụ cột 3 Hoàn tất: RAM = {avg_idle_mem:.1f}MB, E2E Latency = {total_pipeline_lat:.2f}ms")
        return p3_res

    # =========================================================================
    # PILLAR 4: BURST CONCURRENCY STRESS & RESILIENCE
    # =========================================================================
    def validate_pillar4_stress_resilience(self, burst_events_count: int = 500) -> Dict[str, Any]:
        """Kiểm định khả năng chịu tải đột biến (đa tiến trình/đa kết nối độc lập) và xử lý các trường hợp biên."""
        self._notify(80, "Trụ cột 4: Bắn tải đột biến 500 sự kiện đồng thời & Kiểm tra trường hợp biên...")
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            stress_db = f.name
        conn = DatabaseConnection(stress_db)
        event_repo = EventRepository(conn)

        # 1. Burst Concurrency Test: đa tiến trình độc lập (hoặc đa kết nối độc lập khi frozen)
        errors: List[str] = []
        n_workers = 4
        events_per_worker = burst_events_count // n_workers
        concurrency_mode = "multi_process"
        t_burst_start = time.perf_counter()

        if not is_frozen():
            worker_code = (
                "import sys, time; "
                "from pathlib import Path; "
                f"sys.path.insert(0, {repr(str(ROOT))}); "
                "from shared.storage import DatabaseConnection, EventRepository; "
                "db_p, wid, n_ev = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]); "
                "c = DatabaseConnection(db_p); "
                "repo = EventRepository(c); "
                "[repo.add_event({'kind': 'file_modified', 'ts': time.time(), 'path': f'C:/stress/p{wid}_f{i}.dat', 'sensitivity': 20, 'pii': {'email': 1}}) for i in range(n_ev)]; "
                "c.close()"
            )
            procs = [
                subprocess.Popen(
                    [sys.executable, "-c", worker_code, stress_db, str(wid), str(events_per_worker)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0,
                )
                for wid in range(n_workers)
            ]
            for p in procs:
                _, err_txt = p.communicate(timeout=30)
                if p.returncode != 0:
                    errors.append(err_txt.strip() or f"Process exited {p.returncode}")
        else:
            concurrency_mode = "multi_connection_threads"

            def worker(tid: int):
                w_conn = DatabaseConnection(stress_db)
                w_repo = EventRepository(w_conn)
                try:
                    for i in range(events_per_worker):
                        w_repo.add_event({
                            "kind": "file_modified",
                            "ts": time.time(),
                            "path": f"C:/stress/t{tid}_f{i}.dat",
                            "sensitivity": 20,
                            "pii": {"email": 1},
                        })
                except Exception as e:
                    errors.append(str(e))
                finally:
                    w_conn.close()

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_workers)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

        burst_duration = time.perf_counter() - t_burst_start
        actual_written = event_repo.count_events()
        expected_written = n_workers * events_per_worker
        burst_throughput_eps = expected_written / max(0.001, burst_duration)

        # 2. Edge Case 1: Tệp rỗng 0 bytes
        from agent.file_extractor import read_text
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
            empty_path = f.name
        empty_res = read_text(empty_path)
        empty_safe = (empty_res == "")
        try:
            os.remove(empty_path)
        except Exception:
            pass

        # 3. Edge Case 2: Tệp cực lớn (>20MB streaming limit)
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
            large_path = f.name
            f.seek(22 * 1024 * 1024)
            f.write(b"SAMPLE DATA")
        large_res = read_text(large_path, max_mb=20)
        large_safe = (large_res == "")
        try:
            os.remove(large_path)
        except Exception:
            pass

        # 4. Edge Case 3: Ollama Local LLM Offline Fallback
        cfg = load_config()
        cfg["ollama"]["url"] = "http://127.0.0.1:59999"
        from agent.llm import LLMAnalyzer
        llm = LLMAnalyzer(cfg)
        llm_available = llm.available()
        sample_alert = {
            "rule": "R01_SENSITIVE_FILE",
            "score": 60,
            "title": "Tệp CCCD",
            "path": "C:/test.docx",
            "process": "word.exe",
            "pii": {"cccd": 1},
        }
        res_fallback = llm.analyze(sample_alert)
        fallback_safe = (not llm_available) and (res_fallback is None)

        conn.close()
        for suffix in ("", "-wal", "-shm"):
            try:
                os.remove(stress_db + suffix)
            except Exception:
                pass

        zero_lock = (len(errors) == 0 and actual_written == expected_written)
        tp_ok = burst_throughput_eps >= SLA_THRESHOLDS["p4_throughput_min_eps"]
        edge_ok = (empty_safe and large_safe and fallback_safe)

        p4_res = {
            "burst_concurrency": {
                "mode": concurrency_mode,
                "events_sent": expected_written,
                "events_persisted": actual_written,
                "concurrency_errors": len(errors),
                "burst_duration_sec": round(burst_duration, 3),
                "burst_throughput_events_per_sec": round(burst_throughput_eps, 1),
                "database_is_locked_occurrences": sum(1 for e in errors if "locked" in e.lower()),
            },
            "edge_cases_resilience": {
                "empty_file_handled_gracefully": empty_safe,
                "oversized_file_oom_protection": large_safe,
                "ollama_offline_zero_crash_fallback": fallback_safe,
            },
            "sla_check": {
                "zero_lock_errors": zero_lock,
                "throughput_target_gte_200eps": tp_ok,
                "all_edge_cases_passed": edge_ok,
                "verdict": (zero_lock and tp_ok and edge_ok),
            }
        }
        self.results["pillar4_stress_resilience"] = p4_res
        self._notify(88, f"Trụ cột 4 Hoàn tất: {concurrency_mode}, Throughput = {burst_throughput_eps:.0f} eps")
        return p4_res

    # =========================================================================
    # PILLAR 5: CLOSED-LOOP HUMAN-IN-THE-LOOP & SHA-256 INTEGRITY
    # =========================================================================
    def validate_pillar5_hitl_integrity(self) -> Dict[str, Any]:
        """Kiểm định chu trình phê duyệt HITL khép kín qua DatabaseService & Toàn vẹn băm SHA-256."""
        self._notify(90, "Trụ cột 5: Kiểm định quy trình Human-in-the-Loop & Toàn vẹn băm SHA-256...")
        from app.services.database_service import DatabaseService

        tmp_dir = Path(tempfile.mkdtemp())
        vault_dir = tmp_dir / "quarantine_vault"
        hitl_db = tmp_dir / "hitl.db"
        vault_dir.mkdir(parents=True, exist_ok=True)

        test_file = tmp_dir / "hop_dong_tin_dung.docx"
        original_content = b"BAN_GOC_DU_LIEU_NHAY_CAM_CCCD_001099012345_KHOI_PHUC_TOAN_VEN_100%"
        test_file.write_bytes(original_content)
        sha256_original = hashlib.sha256(original_content).hexdigest()

        # Kiểm thử toàn bộ vòng đời HITL thật qua Database + Approve + Quarantine + Restore
        svc = DatabaseService(str(hitl_db), str(vault_dir))
        aid = svc._alerts.add_alert(
            {"rule": "R01_SENSITIVE_FILE", "score": 85, "title": "Tệp hợp đồng chứa CCCD", "path": str(test_file)},
            "high", "Kiểm định HITL", 0
        )
        act_id = svc._actions.add_action(aid, "quarantine", str(test_file))
        approve_res = svc.approve_action(act_id)
        svc._connection.close()

        conn_check = DatabaseConnection(str(hitl_db))
        act_row = ActionRepository(conn_check).get_action(act_id)
        alert_row = AlertRepository(conn_check).get_alert_detail(aid)
        conn_check.close()

        ok_q = bool(approve_res.get("ok"))
        db_closed_loop_ok = (
            bool(act_row and act_row.get("status") == "executed")
            and bool(alert_row and alert_row.get("status") == "handled")
        )
        file_disappeared = not test_file.exists()

        q_items = list_quarantine(str(vault_dir))
        vault_file_exists = len(q_items) > 0
        quarantined_path = q_items[0]["file"] if q_items else None

        sha256_restored = ""
        restored_perfect = False
        if quarantined_path:
            restore_file(str(quarantined_path))
            if test_file.exists():
                restored_content = test_file.read_bytes()
                sha256_restored = hashlib.sha256(restored_content).hexdigest()
                restored_perfect = (sha256_original == sha256_restored)

        try:
            for p in tmp_dir.glob("**/*"):
                if p.is_file():
                    p.unlink()
            for p in reversed(list(tmp_dir.glob("**/*"))):
                if p.is_dir():
                    p.rmdir()
            tmp_dir.rmdir()
        except Exception:
            pass

        p5_res = {
            "quarantine_workflow": {
                "original_sha256": sha256_original,
                "quarantine_success": ok_q and file_disappeared and vault_file_exists,
                "hitl_db_closed_loop": db_closed_loop_ok,
                "restored_sha256": sha256_restored,
                "bit_for_bit_hash_match": restored_perfect,
            },
            "sla_check": {
                "quarantine_executed_safely": ok_q and file_disappeared,
                "hitl_db_status_verified": db_closed_loop_ok,
                "restoration_100pct_intact": restored_perfect,
                "verdict": (ok_q and file_disappeared and db_closed_loop_ok and restored_perfect),
            }
        }
        self.results["pillar5_hitl_integrity"] = p5_res
        self._notify(95, "Trụ cột 5 Hoàn tất: Chu trình HITL DB & SHA-256 bit-for-bit")
        return p5_res

    # =========================================================================
    # MASTER RUNNER & REPORT GENERATION
    # =========================================================================
    def run_all(self) -> Dict[str, Any]:
        """Thực thi toàn bộ 5 trụ cột và xuất báo cáo kiểm định trung thực."""
        self.validate_pillar1_detection()
        self.validate_pillar2_ueba()
        self.validate_pillar3_sla()
        self.validate_pillar4_stress_resilience()
        self.validate_pillar5_hitl_integrity()

        p1_ok = self.results["pillar1_detection"]["sla_check"]["verdict"]
        p2_ok = self.results["pillar2_ueba"]["sla_check"]["verdict"]
        p3_ok = self.results["pillar3_sla"]["sla_check"]["verdict"]
        p4_ok = self.results["pillar4_stress_resilience"]["sla_check"]["verdict"]
        p5_ok = self.results["pillar5_hitl_integrity"]["sla_check"]["verdict"]

        total_pillars_passed = sum([p1_ok, p2_ok, p3_ok, p4_ok, p5_ok])
        overall_verdict = "PASS" if total_pillars_passed == 5 else "FAIL"

        self.results["summary_scorecard"] = {
            "total_pillars": 5,
            "passed_pillars": total_pillars_passed,
            "compliance_percent": round((total_pillars_passed / 5) * 100, 1),
            "status": overall_verdict,
            "dataset_nature": "simulated_and_regression",
            "sla_thresholds": SLA_THRESHOLDS,
            "p1_detector_robustness": p1_ok,
            "p2_ueba_machine_learning": p2_ok,
            "p3_endpoint_resource_sla": p3_ok,
            "p4_concurrency_resilience": p4_ok,
            "p5_hitl_data_integrity": p5_ok,
        }

        self._export_reports()
        self._notify(100, f"Hoàn tất kiểm định! Kết quả: {overall_verdict} ({total_pillars_passed}/5 Pillars Đạt)")
        return self.results

    def _export_reports(self):
        """Xuất dữ liệu JSON và tài liệu Báo cáo Markdown chi tiết phản ánh đúng PASS/FAIL thực tế."""
        from shared.paths import get_eval_dir
        from shared.version import APP_VERSION
        data_dir = get_eval_dir()

        json_path = data_dir / "validated_mvp_metrics.json"
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(self.results, f, indent=2, ensure_ascii=False)

        p1 = self.results["pillar1_detection"]["overall"]
        p2 = self.results["pillar2_ueba"]
        p3 = self.results["pillar3_sla"]
        p4 = self.results["pillar4_stress_resilience"]
        p5 = self.results["pillar5_hitl_integrity"]["quarantine_workflow"]
        sc = self.results["summary_scorecard"]

        is_pass = sc["status"] == "PASS"
        verdict_summary = (
            f"**KẾT LUẬN: PASS — Toàn bộ 5/5 trụ cột kiểm định hồi quy & mô phỏng đều ĐẠT ngưỡng SLA.**"
            if is_pass
            else f"**KẾT LUẬN: FAIL — Có {5 - sc['passed_pillars']}/5 trụ cột CHƯA ĐẠT ngưỡng SLA đã công bố ({sc['passed_pillars']}/5 Đạt).**"
        )

        md_content = f"""# BÁO CÁO KIỂM ĐỊNH THỰC NGHIỆM (SENTINEL DLP AI v{APP_VERSION})

> **Minh bạch phương pháp luận:** Bộ kiểm định tự động này sử dụng dữ liệu tổng hợp có kiểm soát (`eval.synth`) và kịch bản mô phỏng để đánh giá hồi quy kỹ thuật 5 trụ cột; **không thay thế** cho đánh giá dài hạn trên dữ liệu người dùng thực tế ngoài hiện trường.

- **Thời gian thực hiện:** {self.results["meta"]["timestamp"]}
- **Môi trường đo đạc:** {self.results["meta"]["platform"]} (Python {self.results["meta"]["python_version"]})
- **Cấu hình phần cứng:** {self.results["meta"]["cpu_count"]} vCPU, {self.results["meta"]["total_ram_gb"]} GB RAM
- **Kết quả tổng quan:** **{sc["status"]} ({sc["passed_pillars"]}/{sc["total_pillars"]} TRỤ CỘT ĐẠT - {sc["compliance_percent"]}%)**

---

## 1. BẢNG TỔNG HỢP KẾT QUẢ (EXECUTIVE SCORECARD)

| Trụ cột Kiểm định | Chỉ tiêu Đo lường | Ngưỡng SLA Chuẩn hóa | Kết quả Đo thực tế | Trạng thái |
| :--- | :--- | :--- | :--- | :---: |
| **Trụ cột 1: Nhận diện PII & Khử Báo động giả** | F1-Score<br>FPR trên Hard-Negatives | >= {SLA_THRESHOLDS["p1_f1_min"]:.1%}<br><= {SLA_THRESHOLDS["p1_fpr_max"]:.1%} | **{p1["f1_score"]:.2%}**<br>**{p1["fp_rate_on_hard_negatives"]:.2%}** | {"PASS" if sc["p1_detector_robustness"] else "FAIL"} |
| **Trụ cột 2: Học máy UEBA (Isolation Forest)** | ROC-AUC<br>FPR tại Threshold 60 | >= {SLA_THRESHOLDS["p2_roc_auc_min"]:.3f}<br><= {SLA_THRESHOLDS["p2_fpr_max"]:.1%} | **{p2["classification_at_threshold_60"]["roc_auc"]:.4f}**<br>**{p2["classification_at_threshold_60"]["false_positive_rate"]:.2%}** | {"PASS" if sc["p2_ueba_machine_learning"] else "FAIL"} |
| **Trụ cột 3: SLA Tài nguyên & Độ trễ Máy trạm** | RAM Working Set / CPU<br>Độ trễ E2E Pipeline | <= {SLA_THRESHOLDS["p3_ram_max_mb"]:.0f} MB / <= {SLA_THRESHOLDS["p3_cpu_idle_max_pct"]:.1f}%<br><= {SLA_THRESHOLDS["p3_pipeline_latency_max_ms"]:.1f} ms | **{p3["resource_utilization"]["ram_footprint_mb"]} MB / {p3["resource_utilization"]["idle_cpu_percent"]}%**<br>**{p3["latencies_ms"]["end_to_end_pipeline_avg_ms"]} ms** | {"PASS" if sc["p3_endpoint_resource_sla"] else "FAIL"} |
| **Trụ cột 4: Chịu tải Đột biến & Xử lý Biên** | Lỗi khóa SQLite ({p4["burst_concurrency"].get("mode", "multi")})<br>Thông lượng & Trường hợp biên | 0 lỗi (`locked`)<br>>= {SLA_THRESHOLDS["p4_throughput_min_eps"]:.0f} eps | **{p4["burst_concurrency"]["database_is_locked_occurrences"]} lỗi**<br>**{p4["burst_concurrency"]["burst_throughput_events_per_sec"]} eps** | {"PASS" if sc["p4_concurrency_resilience"] else "FAIL"} |
| **Trụ cột 5: Human-in-the-Loop & Toàn vẹn File** | Vòng đời DB HITL<br>Khớp mã băm SHA-256 | Executed -> Handled<br>Bit-for-bit (100%) | **{"Khớp quy trình DB" if p5.get("hitl_db_closed_loop") else "Lỗi trạng thái DB"}**<br>**{"Trùng khớp 100%" if p5["bit_for_bit_hash_match"] else "Sai lệch hash"}** | {"PASS" if sc["p5_hitl_data_integrity"] else "FAIL"} |

---

## 2. PHÂN TÍCH CHI TIẾT TỪNG TRỤ CỘT

### 2.1. Trụ cột 1: Độ chính xác & Triệt tiêu Báo động giả (Dữ liệu tổng hợp `eval.synth`)
- **True Positives:** {p1["total_tp"]} | **False Positives:** {p1["total_fp"]} ({p1["false_positive_count"]}/500 mẫu âm tính khó) | **False Negatives:** {p1["total_fn"]}
- **Precision:** `{p1["precision"]:.2%}` | **Recall:** `{p1["recall"]:.2%}` | **F1-Score:** `{p1["f1_score"]:.2%}`
- **Tốc độ quét:** `{p1["throughput_kb_s"]} KB/s` (~`{p1["latency_per_doc_ms"]} ms`/tài liệu)

### 2.2. Trụ cột 2: Học máy UEBA (Dữ liệu mô phỏng phiên làm việc)
- **Phân phối bình thường:** p50={p2["benign_distribution"]["p50_median"]}, p95={p2["benign_distribution"]["p95"]}, max={p2["benign_distribution"]["max"]}
- **Phân phối bất thường:** mean={p2["threat_distribution"]["mean"]}, min={p2["threat_distribution"]["min"]}
- **ROC-AUC:** `{p2["classification_at_threshold_60"]["roc_auc"]:.4f}` | **FPR@60:** `{p2["classification_at_threshold_60"]["false_positive_rate"]:.2%}` | **Recall@60:** `{p2["classification_at_threshold_60"]["recall"]:.2%}`

### 2.3. Trụ cột 3: SLA Hiệu năng & Mức tiêu hao tài nguyên
- **CPU nhàn rỗi:** `{p3["resource_utilization"]["idle_cpu_percent"]}%` (Ngưỡng `<= {SLA_THRESHOLDS["p3_cpu_idle_max_pct"]}%` — {"PASS" if p3["sla_check"]["cpu_idle_target_lte_2pct"] else "FAIL"})
- **RAM Working Set tiến trình đo:** `{p3["resource_utilization"]["ram_footprint_mb"]} MB` (Ngưỡng `<= {SLA_THRESHOLDS["p3_ram_max_mb"]:.0f} MB` — {"PASS" if p3["sla_check"]["ram_target_ok"] else "FAIL"})
- **Rule Engine Avg:** `{p3["latencies_ms"]["rule_engine_avg_ms"]} ms` (p95={p3["latencies_ms"]["rule_engine_p95_ms"]} ms)
- **UEBA Inference Avg:** `{p3["latencies_ms"]["ueba_inference_avg_ms"]} ms` (p95={p3["latencies_ms"]["ueba_inference_p95_ms"]} ms)
- **E2E Pipeline thực tế (Enrich + RiskEngine + DB):** `{p3["latencies_ms"]["end_to_end_pipeline_avg_ms"]} ms`

### 2.4. Trụ cột 4: Chịu tải Đồng thời & Xử lý Biên
- **Chế độ kiểm thử:** `{p4["burst_concurrency"].get("mode")}` ({p4["burst_concurrency"]["events_persisted"]}/{p4["burst_concurrency"]["events_sent"]} sự kiện, {p4["burst_concurrency"]["concurrency_errors"]} lỗi)
- **Thông lượng:** `{p4["burst_concurrency"]["burst_throughput_events_per_sec"]} eps` (Ngưỡng `>= {SLA_THRESHOLDS["p4_throughput_min_eps"]} eps`)
- **Edge cases:** Rỗng=`{p4["edge_cases_resilience"]["empty_file_handled_gracefully"]}`, Quá lớn=`{p4["edge_cases_resilience"]["oversized_file_oom_protection"]}`, Ollama Offline=`{p4["edge_cases_resilience"]["ollama_offline_zero_crash_fallback"]}`

### 2.5. Trụ cột 5: Vòng đời HITL & Toàn vẹn File SHA-256
- **SHA-256 gốc:** `{p5["original_sha256"]}`
- **SHA-256 sau khôi phục:** `{p5["restored_sha256"]}`
- **HITL DB closed-loop (approve -> executed -> handled):** `{p5.get("hitl_db_closed_loop")}`

---

## 3. KẾT LUẬN

{verdict_summary}
"""
        report_path = data_dir / "VALIDATED_MVP_REPORT.md"
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(md_content)


def main():
    print("=" * 75)
    print("   SENTINEL DLP AI v2.1 - VALIDATED MVP VERIFICATION SUITE")
    print("=" * 75)
    validator = MVPValidator()
    results = validator.run_all()
    sc = results["summary_scorecard"]
    print("\n" + "=" * 75)
    print(f" KẾT QUẢ KIỂM ĐỊNH TỔNG QUAN: {sc['status']} ({sc['passed_pillars']}/{sc['total_pillars']} ĐẠT - {sc['compliance_percent']}%)")
    print(" Báo cáo Markdown chi tiết đã xuất tại: data/eval/VALIDATED_MVP_REPORT.md")
    print(" Dữ liệu JSON chỉ số đã lưu tại: data/eval/validated_mvp_metrics.json")
    print("=" * 75)


if __name__ == "__main__":
    main()
