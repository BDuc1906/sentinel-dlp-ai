"""Đánh giá bộ phát hiện PII trên tập kiểm thử độc lập đa định dạng (Document-Level + Entity-Span Localization).

Chạy: python -m eval.evaluate_pii_independent
Xuất:
- data/eval/independent_pii_report.md
- data/eval/independent_pii_metrics.json
"""
import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

from agent.config import ROOT
from agent.detectors import LABELS, scan_text
from agent.file_extractor import extract_text

KINDS = ["cccd", "cmnd", "phone", "email", "card", "bank", "mst", "address", "api_key", "db_uri", "secret", "payroll"]


def _span_iou(a: Tuple[int, int], b: Tuple[int, int]) -> float:
    inter = max(0, min(a[1], b[1]) - max(a[0], b[0]))
    union = max(a[1], b[1]) - min(a[0], b[0])
    return (inter / union) if union > 0 else 0.0


def evaluate_corpus(corpus_dir: Path | None = None) -> Dict[str, Any]:
    cdir = corpus_dir or (ROOT / "data" / "eval" / "independent_pii_corpus")
    manifest_path = cdir / "manifest.json"
    items = json.loads(manifest_path.read_text(encoding="utf-8"))

    per_class = {k: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for k in KINDS}
    span_per_class = {k: {"tp": 0, "fp": 0, "fn": 0} for k in KINDS}
    doc_cm = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    error_cases: List[Dict[str, Any]] = []
    span_errors: List[Dict[str, Any]] = []
    doc_results: List[Dict[str, Any]] = []

    for entry in items:
        fpath = cdir / entry["file"]
        expected = set(entry.get("expected_labels", []))
        is_sens_true = bool(entry.get("is_sensitive", len(expected) > 0))

        ext_res = extract_text(fpath)
        text = ext_res.text or ""
        scan = scan_text(text) if text else {"counts": {}, "entities": [], "sensitivity": 0, "sensitivity_level": "low"}
        pred = set(scan.get("counts", {}).keys())
        pred_entities = list(scan.get("entities", []))
        is_sens_pred = len(pred) > 0

        if is_sens_true and is_sens_pred:
            doc_cm["tp"] += 1
        elif (not is_sens_true) and is_sens_pred:
            doc_cm["fp"] += 1
        elif is_sens_true and (not is_sens_pred):
            doc_cm["fn"] += 1
        else:
            doc_cm["tn"] += 1

        for k in KINDS:
            if k in expected and k in pred:
                per_class[k]["tp"] += 1
            elif k not in expected and k in pred:
                per_class[k]["fp"] += 1
            elif k in expected and k not in pred:
                per_class[k]["fn"] += 1
            else:
                per_class[k]["tn"] += 1

        # Định vị thực thể theo từng vị trí (Entity-Instance & Character Span Offset)
        gt_spans: List[Dict[str, Any]] = []
        search_cursor: Dict[Tuple[str, str], int] = {}
        for gt in entry.get("expected_entities", []):
            gk = gt["kind"]
            sub = gt["text"]
            start_from = search_cursor.get((gk, sub), 0)
            idx = text.find(sub, start_from)
            if idx < 0:
                idx = text.find(sub)
            if idx >= 0:
                search_cursor[(gk, sub)] = idx + len(sub)
                gt_spans.append({"kind": gk, "start": idx, "end": idx + len(sub), "matched": False})
            else:
                gt_spans.append({"kind": gk, "start": -1, "end": -1, "matched": False})

        matched_pred_indices = set()
        for g in gt_spans:
            if g["start"] < 0:
                span_per_class[g["kind"]]["fn"] += 1
                span_errors.append({"file": entry["file"], "kind": g["kind"], "issue": "ground_truth_text_not_found"})
                continue
            best_idx = -1
            best_iou = 0.0
            for pi, p in enumerate(pred_entities):
                if pi in matched_pred_indices or p["kind"] != g["kind"]:
                    continue
                iou = _span_iou((g["start"], g["end"]), (p["start"], p["end"]))
                if iou >= 0.8 and iou > best_iou:
                    best_iou = iou
                    best_idx = pi
            if best_idx >= 0:
                matched_pred_indices.add(best_idx)
                g["matched"] = True
                span_per_class[g["kind"]]["tp"] += 1
            else:
                span_per_class[g["kind"]]["fn"] += 1
                span_errors.append({
                    "file": entry["file"],
                    "kind": g["kind"],
                    "issue": "missed_entity_span",
                    "gt_span": [g["start"], g["end"]],
                })

        for pi, p in enumerate(pred_entities):
            if pi not in matched_pred_indices:
                if p["kind"] in span_per_class:
                    span_per_class[p["kind"]]["fp"] += 1
                span_errors.append({
                    "file": entry["file"],
                    "kind": p["kind"],
                    "issue": "extra_or_misaligned_span",
                    "pred_span": [p["start"], p["end"]],
                    "masked": p.get("masked"),
                })

        fp_labels = sorted(pred - expected)
        fn_labels = sorted(expected - pred)
        if fp_labels or fn_labels:
            error_cases.append({
                "file": entry["file"],
                "expected": sorted(expected),
                "predicted": sorted(pred),
                "false_positives": fp_labels,
                "false_negatives": fn_labels,
            })

        doc_results.append({
            "file": entry["file"],
            "extract_status": ext_res.status,
            "expected": sorted(expected),
            "predicted": sorted(pred),
            "gt_entity_count": len(gt_spans),
            "pred_entity_count": len(pred_entities),
            "sensitivity": scan.get("sensitivity", 0),
            "sensitivity_level": scan.get("sensitivity_level", "low"),
        })

    total_tp = sum(v["tp"] for v in per_class.values())
    total_fp = sum(v["fp"] for v in per_class.values())
    total_fn = sum(v["fn"] for v in per_class.values())
    total_tn = sum(v["tn"] for v in per_class.values())

    micro_p = total_tp / (total_tp + total_fp) if (total_tp + total_fp) else 0.0
    micro_r = total_tp / (total_tp + total_fn) if (total_tp + total_fn) else 0.0
    micro_f1 = (2 * micro_p * micro_r / (micro_p + micro_r)) if (micro_p + micro_r) else 0.0
    micro_fpr = total_fp / (total_fp + total_tn) if (total_fp + total_tn) else 0.0

    sp_tp = sum(v["tp"] for v in span_per_class.values())
    sp_fp = sum(v["fp"] for v in span_per_class.values())
    sp_fn = sum(v["fn"] for v in span_per_class.values())
    sp_p = sp_tp / (sp_tp + sp_fp) if (sp_tp + sp_fp) else 0.0
    sp_r = sp_tp / (sp_tp + sp_fn) if (sp_tp + sp_fn) else 0.0
    sp_f1 = (2 * sp_p * sp_r / (sp_p + sp_r)) if (sp_p + sp_r) else 0.0

    doc_p = doc_cm["tp"] / (doc_cm["tp"] + doc_cm["fp"]) if (doc_cm["tp"] + doc_cm["fp"]) else 0.0
    doc_r = doc_cm["tp"] / (doc_cm["tp"] + doc_cm["fn"]) if (doc_cm["tp"] + doc_cm["fn"]) else 0.0
    doc_f1 = (2 * doc_p * doc_r / (doc_p + doc_r)) if (doc_p + doc_r) else 0.0
    doc_fpr = doc_cm["fp"] / (doc_cm["fp"] + doc_cm["tn"]) if (doc_cm["fp"] + doc_cm["tn"]) else 0.0

    return {
        "total_docs": len(items),
        "per_class": per_class,
        "micro": {
            "tp": total_tp, "fp": total_fp, "fn": total_fn, "tn": total_tn,
            "precision": round(micro_p, 4),
            "recall": round(micro_r, 4),
            "f1": round(micro_f1, 4),
            "fpr": round(micro_fpr, 4),
        },
        "span_level": {
            "per_class": span_per_class,
            "tp": sp_tp, "fp": sp_fp, "fn": sp_fn,
            "precision": round(sp_p, 4),
            "recall": round(sp_r, 4),
            "f1": round(sp_f1, 4),
        },
        "doc_level": {
            "confusion_matrix": doc_cm,
            "precision": round(doc_p, 4),
            "recall": round(doc_r, 4),
            "f1": round(doc_f1, 4),
            "fpr": round(doc_fpr, 4),
        },
        "error_cases": error_cases,
        "span_errors": span_errors,
        "doc_results": doc_results,
    }


def main():
    metrics = evaluate_corpus()
    out_dir = ROOT / "data" / "eval"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "independent_pii_metrics.json").write_text(
        json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    cm = metrics["doc_level"]["confusion_matrix"]
    dl = metrics["doc_level"]
    mi = metrics["micro"]
    sp = metrics["span_level"]
    lines = [
        "# BÁO CÁO ĐÁNH GIÁ PII DETECTOR TRÊN TẬP KIỂM THỬ ĐỘC LẬP (DOC + ENTITY SPAN)",
        "",
        f"- **Tổng số tài liệu kiểm thử độc lập:** `{metrics['total_docs']}` (đa định dạng `.txt`, `.csv`, `.json`, `.env`, `.log`, `.pem`, `.md` — tách biệt hoàn toàn khỏi `eval/synth.py`).",
        "",
        "## 1. Ma trận nhầm lẫn cấp tài liệu (Document-Level Confusion Matrix)",
        "",
        "| Thực tế \\ Dự đoán | Có PII (Positive) | Sạch (Negative) |",
        "|---|---|---|",
        f"| **Có PII (Actual Positive)** | TP = **{cm['tp']}** | FN = **{cm['fn']}** |",
        f"| **Sạch (Actual Negative)** | FP = **{cm['fp']}** | TN = **{cm['tn']}** |",
        "",
        f"- **Document Precision:** `{dl['precision']:.2%}` | **Recall:** `{dl['recall']:.2%}` | **F1-score:** `{dl['f1']:.2%}` | **False Positive Rate (FPR):** `{dl['fpr']:.2%}`",
        "",
        "## 2. Kết quả định vị từng thực thể & vị trí ký tự (Entity-Span Localization IoU >= 0.80)",
        "",
        f"- **Tổng thực thể kiểm chứng:** `TP = {sp['tp']}`, `FP = {sp['fp']}`, `FN = {sp['fn']}`",
        f"- **Entity-Span Precision:** `{sp['precision']:.2%}` | **Recall:** `{sp['recall']:.2%}` | **F1-score:** `{sp['f1']:.2%}`",
        "",
        "| Loại PII | Doc TP | Doc FP | Doc FN | Doc TN | Span TP | Span FP | Span FN | Span F1 |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for k in KINDS:
        v = metrics["per_class"][k]
        sv = sp["per_class"][k]
        s_den = 2 * sv["tp"] + sv["fp"] + sv["fn"]
        s_f1 = (2 * sv["tp"] / s_den) if s_den else 0.0
        lines.append(
            f"| {LABELS[k]} (`{k}`) | {v['tp']} | {v['fp']} | {v['fn']} | {v['tn']} | "
            f"{sv['tp']} | {sv['fp']} | {sv['fn']} | {s_f1:.3f} |"
        )
    lines.extend([
        "",
        f"**Doc-Class Micro-Average:** Precision `{mi['precision']:.2%}`, Recall `{mi['recall']:.2%}`, F1 `{mi['f1']:.2%}`, FPR `{mi['fpr']:.2%}`",
        "",
        "## 3. Phân tích False Positive / False Negative & Sai lệch vị trí Span",
        "",
    ])
    if not metrics["error_cases"] and not metrics["span_errors"]:
        lines.append("- Không ghi nhận sai lệch cấp tài liệu hay cấp vị trí thực thể trên tập độc lập hiện tại.")
    else:
        for err in metrics["error_cases"]:
            lines.append(
                f"- [Doc] `{err['file']}`: expected={err['expected']} | predicted={err['predicted']} | FP={err['false_positives']} | FN={err['false_negatives']}"
            )
        for se in metrics["span_errors"]:
            lines.append(f"- [Span] `{se}`")
    lines.extend([
        "",
        "> **Ghi chú phương pháp luận:** Bộ đánh giá này kiểm chứng cả nhãn tài liệu lẫn từng vị trí xuất hiện thực thể (`start`, `end`, `IoU >= 0.80`) trên dữ liệu tự biên soạn tách biệt khỏi `eval/synth.py`, không thay thế cho dữ liệu nhạy cảm thực địa chưa được kiểm thử.",
    ])

    md_path = out_dir / "independent_pii_report.md"
    md_path.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    print(f"\n[OK] Da xuat bao cao doc lap tai: {md_path}")


if __name__ == "__main__":
    main()
