"""Đánh giá bộ phát hiện PII trên dữ liệu giả lập: Precision/Recall/F1 từng loại.

Chạy:  python -m eval.evaluate_detector [--n 200] [--seed 2026]
Kết quả: data/eval/detector_report.md
"""
import argparse
from pathlib import Path

from agent.config import ROOT
from agent.detectors import LABELS, scan_text

from .synth import negative_doc, positive_doc, rng

KINDS = ["cccd", "phone", "card", "email", "cmnd", "mst", "bank", "address", "secret", "api_key", "db_uri", "payroll"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=200, help="số văn bản mỗi loại")
    ap.add_argument("--seed", type=int, default=2026)
    args = ap.parse_args()
    r = rng(args.seed)
    docs = [positive_doc(r, k) for k in KINDS for _ in range(args.n)]
    docs += [negative_doc(r) for _ in range(args.n * 2)]
    tp = {k: 0 for k in KINDS}
    fp = {k: 0 for k in KINDS}
    fn = {k: 0 for k in KINDS}
    fp_docs = 0
    for text, truth in docs:
        pred = set(scan_text(text)["counts"])
        for k in KINDS:
            if k in truth and k in pred:
                tp[k] += 1
            elif k in pred:
                fp[k] += 1
            elif k in truth:
                fn[k] += 1
        if not truth and pred:
            fp_docs += 1
    lines = ["# Báo cáo đánh giá bộ phát hiện PII (dữ liệu giả lập)", "",
             f"Seed {args.seed}; {args.n} văn bản dương tính mỗi loại + {args.n * 2} văn bản "
             f"âm tính chứa nhiều số dễ nhầm.", "",
             "| Loại | TP | FP | FN | Precision | Recall | F1 |", "|---|---|---|---|---|---|---|"]
    T = F = N = 0
    for k in KINDS:
        p = tp[k] / (tp[k] + fp[k]) if tp[k] + fp[k] else 0
        rc = tp[k] / (tp[k] + fn[k]) if tp[k] + fn[k] else 0
        f1 = 2 * p * rc / (p + rc) if p + rc else 0
        lines.append(f"| {LABELS[k]} | {tp[k]} | {fp[k]} | {fn[k]} | {p:.3f} | {rc:.3f} | {f1:.3f} |")
        T, F, N = T + tp[k], F + fp[k], N + fn[k]
    P = T / (T + F) if T + F else 0
    R = T / (T + N) if T + N else 0
    lines += ["", f"**Micro:** Precision {P:.3f}, Recall {R:.3f}, F1 {2 * P * R / (P + R):.3f}",
              f"**Văn bản âm tính bị báo nhầm:** {fp_docs}/{args.n * 2} "
              f"({fp_docs / (args.n * 2):.1%})", "",
              "> Lưu ý: dữ liệu do chính tác giả sinh ra nên kết quả chỉ mang tính kiểm thử "
              "hồi quy, chưa đại diện cho dữ liệu thật."]
    out = ROOT / "data" / "eval" / "detector_report.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    print(f"\nĐã ghi: {out}")


if __name__ == "__main__":
    main()
