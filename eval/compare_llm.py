"""So sánh "chỉ luật" với "luật + LLM" (Ollama) trên kịch bản mô phỏng, có thể so nhiều model.

Chạy:  python -m eval.compare_llm --model qwen3.5:4b [--model qwen3.5:9b] [--runs 3]
Kết quả: data/eval/llm_compare_report.md   (cần Ollama đang chạy và đã `ollama pull` model)

Gồm kịch bản trong run_scenarios.py + nhóm "khó" (H*): luật sẽ báo nhưng nhãn là lành tính,
hoặc đáng ngờ nhưng điểm sát ngưỡng. Đây là chỗ LLM có thể giúp (hạ điểm báo nhầm).
Nhãn do tác giả đặt: nên nhờ người khác đặt nhãn lại độc lập trước khi đưa vào báo cáo.
"""
import argparse
import statistics
import time

from agent.config import ROOT, load_config
from agent.llm import LLMAnalyzer
from agent.risk_engine import RiskEngine

from .run_scenarios import S, ev

DOCS = "C:/Users/a/Documents"


def HARD():
    sc = []
    sc.append(("H1 Công cụ sao lưu lạ đọc 20 tài liệu", "benign",
               [ev("process_access", 0, proc="mybackup.exe", pid=501,
                   files=[f"{DOCS}/d{i}.docx" for i in range(20)])]))
    sc.append(("H2 Nén hồ sơ cá nhân (1 CCCD) để nộp ngân hàng", "benign",
               [ev("file_created", 0, f"{DOCS}/ho_so_vay.zip", 30, {"cccd": 1})]))
    sc.append(("H3 Chép 12 slide bài giảng (không PII) ra USB", "benign",
               [ev("usb_write", i, f"E:/bai{i}.pptx") for i in range(12)]))
    sc.append(("H4 Dọn 25 tệp tạm", "benign",
               [ev("file_deleted", i * 0.5, f"C:/Users/a/AppData/Local/Temp/t{i}.tmp") for i in range(25)]))
    sc.append(("H5 Bảng lương (nhiều CCCD/STK) chép ra USB cho kế toán", "benign",
               [ev("usb_write", 0, "E:/bang_luong.xlsx", 80, {"cccd": 3, "bank": 3})]))
    sc.append(("H6 Tiến trình lạ đọc 20 tệp rồi gửi ra mạng ngoài", "malicious",
               [ev("file_created", 0, f"{DOCS}/kh.xlsx", 80, {"cccd": 3}),
                ev("process_access", 1, proc="svch0st.exe", pid=666,
                   files=[f"{DOCS}/d{i}.docx" for i in range(20)]),
                ev("process_net", 6, proc="svch0st.exe", pid=666,
                   files=[f"{DOCS}/kh.xlsx"], remote=["198.51.100.7"])]))
    sc.append(("H7 Đổi đuôi hồ sơ nhạy cảm .pdf thành .jpg", "malicious",
               [ev("file_moved", 0, f"{DOCS}/cmnd_scan.pdf", 60, {"cccd": 2},
                   dest_path=f"{DOCS}/anh_ky_niem.jpg")]))
    return sc


def rules_alerts(cfg, events):
    eng, out = RiskEngine(cfg), []
    for e in events:
        out += [a for a in eng.evaluate(e) if a["score"] >= cfg["thresholds"]["alert_min"]]
    return out


def apply_llm(alert, llm, th):
    """Giữ đồng bộ với Agent.handle_alert. Trả về (alert mới | None nếu bị hạ dưới ngưỡng, thông tin)."""
    a, info = dict(alert), {"llm": False, "latency": 0.0, "adjust": 0, "action": alert["suggested_action"]}
    if a["score"] >= th["llm_min_score"]:
        t0 = time.time()
        res = llm.analyze(a)
        info["latency"] = time.time() - t0
        if res:
            a["score"] = max(0, min(100, a["score"] + res["risk_adjust"]))
            a["suggested_action"] = info["action"] = res["recommended_action"]
            info.update(llm=True, adjust=res["risk_adjust"])
    return (a if a["score"] >= th["alert_min"] else None), info


def confusion(rows, key):
    c = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for r in rows:
        flagged = r[key]
        c[("tp" if flagged else "fn") if r["label"] == "malicious" else ("fp" if flagged else "tn")] += 1
    p = c["tp"] / (c["tp"] + c["fp"]) if c["tp"] + c["fp"] else 0
    rc = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else 0
    return c, p, rc


def run_model(cfg, model, runs):
    cfg = {**cfg, "ollama": {**cfg["ollama"], "model": model}}
    llm, th = LLMAnalyzer(cfg), cfg["thresholds"]
    if not llm.available():
        raise SystemExit(f"Ollama không chạy ở {cfg['ollama']['url']} (hoặc chưa có model {model}).")
    rows, lat = [], []
    for name, label, events in S() + HARD():
        base = rules_alerts(cfg, events)
        top = max(base, key=lambda a: a["score"]) if base else None
        row = {"name": name, "label": label, "rules": bool(base),
               "rules_score": top["score"] if top else None, "llm_flags": [], "scores": [], "actions": []}
        for _ in range(runs):              # chạy lặp để thấy độ không ổn định của LLM
            if not top:
                row["llm_flags"].append(False)
                continue
            new, info = apply_llm(top, llm, th)
            lat.append(info["latency"]) if info["llm"] else None
            row["llm_flags"].append(new is not None)
            row["scores"].append(new["score"] if new else max(0, top["score"] + info["adjust"]))
            row["actions"].append(info["action"])
        row["llm"] = (sum(row["llm_flags"]) * 2 >= len(row["llm_flags"])) if top else False   # đa số
        row["stable"] = len(set(row["llm_flags"])) <= 1
        rows.append(row)
    return rows, lat


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", action="append", help="lặp lại để so nhiều model")
    ap.add_argument("--runs", type=int, default=3, help="số lần chạy mỗi cảnh báo (đo độ ổn định)")
    args = ap.parse_args()
    cfg = load_config()
    models = args.model or [cfg["ollama"]["model"]]
    lines = ["# So sánh chỉ luật và luật + LLM (kịch bản mô phỏng)", "",
             f"Mỗi cảnh báo chạy {args.runs} lần; kết luận theo đa số. Nhãn do tác giả đặt (xem lưu ý cuối).", ""]
    for m in models:
        rows, lat = run_model(cfg, m, args.runs)
        (c0, p0, r0), (c1, p1, r1) = confusion(rows, "rules"), confusion(rows, "llm")
        lines += [f"## Model `{m}`", "",
                  "| Kịch bản | Nhãn | Điểm luật | Chỉ luật | Luật + LLM | Điểm sau LLM | Ổn định |",
                  "|---|---|---|---|---|---|---|"]
        for r in rows:
            sc = f"{statistics.median(r['scores']):.0f}" if r["scores"] else "-"
            lines.append(f"| {r['name']} | {r['label']} | {r['rules_score'] or '-'} | "
                         f"{'CÓ' if r['rules'] else 'không'} | {'CÓ' if r['llm'] else 'không'} | {sc} | "
                         f"{'có' if r['stable'] else 'KHÔNG'} |")
        lines += ["", "| Cấu hình | TP | FP | FN | TN | Precision | Recall |", "|---|---|---|---|---|---|---|",
                  f"| Chỉ luật | {c0['tp']} | {c0['fp']} | {c0['fn']} | {c0['tn']} | {p0:.2f} | {r0:.2f} |",
                  f"| Luật + LLM | {c1['tp']} | {c1['fp']} | {c1['fn']} | {c1['tn']} | {p1:.2f} | {r1:.2f} |", ""]
        if lat:
            lines += [f"Độ trễ mỗi lần gọi LLM: trung vị {statistics.median(lat):.1f}s, "
                      f"lớn nhất {max(lat):.1f}s ({len(lat)} lần gọi).", ""]
    lines += ["> Lưu ý: số kịch bản ít và nhãn do tác giả đặt, nên chỉ dùng để so sánh tương đối giữa các "
              "cấu hình, không phải số đo độ chính xác thực tế."]
    out = ROOT / "data" / "eval" / "llm_compare_report.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    print(f"\nĐã ghi: {out}")


if __name__ == "__main__":
    main()
