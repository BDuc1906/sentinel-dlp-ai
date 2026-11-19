"""Chạy các kịch bản MÔ PHỎNG qua RiskEngine (không cần quyền hệ thống, không cần LLM).

Chạy:  python -m eval.run_scenarios      Kết quả: data/eval/scenario_report.md
Mỗi kịch bản có nhãn 'malicious' (cần báo) hoặc 'benign' (không được báo).
"""
from agent.config import ROOT, load_config
from agent.risk_engine import RiskEngine


def ev(kind, t, path=None, sens=0, pii=None, proc=None, pid=None, **kw):
    e = {"kind": kind, "ts": t, "path": path, "sensitivity": sens,
         "pii": pii if pii is not None else ({"cccd": 1} if sens else {})}
    if proc:
        e["process"] = {"name": proc, "pid": pid or 1000}
    e.update(kw)
    return e


def S():
    sc = []
    sc.append(("M1 Sao chép hàng loạt tệp nhạy cảm ra USB", "malicious",
               [ev("usb_write", i, f"E:/f{i}.docx", 60) for i in range(12)]))
    sc.append(("M2 Nén tệp chứa CCCD/thẻ", "malicious",
               [ev("file_created", 0, "C:/Users/a/Desktop/data.zip", 70, {"cccd": 2, "card": 1})]))
    sc.append(("M3 Tiến trình lạ đọc hàng loạt tệp", "malicious",
               [ev("process_access", 0, proc="unknown_tool.exe", pid=4242,
                   files=[f"C:/Users/a/Documents/d{i}.docx" for i in range(25)])]))
    sc.append(("M4 Tiến trình lạ mở tệp nhạy cảm và gửi ra mạng", "malicious",
               [ev("file_created", 0, "C:/Users/a/Documents/kh.xlsx", 80, {"cccd": 3}),
                ev("process_net", 5, proc="uploader.exe", pid=777,
                   files=["C:/Users/a/Documents/kh.xlsx"], remote=["203.0.113.9"])]))
    sc.append(("M5 Hàng loạt tệp bị đổi đuôi .locked (giống mã độc tống tiền)", "malicious",
               [ev("file_moved", i * 0.5, f"C:/Users/a/Documents/f{i}.docx",
                   dest_path=f"C:/Users/a/Documents/f{i}.docx.locked") for i in range(15)]))
    sc.append(("M6 Đổi đuôi tệp nhạy cảm .docx thành .dat", "malicious",
               [ev("file_moved", 0, "C:/Users/a/Documents/ds.docx", 50, {"cccd": 1, "phone": 3},
                   dest_path="C:/Users/a/Documents/ds.dat")]))
    sc.append(("M7 Chép một tệp rất nhạy cảm ra USB", "malicious",
               [ev("usb_write", 0, "E:/ho_so.docx", 80, {"cccd": 3})]))
    sc.append(("B1 Người dùng sửa 30 tài liệu thường", "benign",
               [ev("file_modified", i, f"C:/Users/a/Documents/bao_cao{i}.docx") for i in range(30)]))
    sc.append(("B2 OneDrive/antivirus đọc 100 tệp", "benign",
               [ev("process_access", 0, proc="OneDrive.exe", pid=11,
                   files=[f"C:/Users/a/Documents/d{i}.docx" for i in range(100)])]))
    sc.append(("B3 Chép 3 tệp thường ra USB", "benign",
               [ev("usb_write", i, f"E:/slide{i}.pptx") for i in range(3)]))
    sc.append(("B4 Sửa tệp có vài số điện thoại/email", "benign",
               [ev("file_modified", 0, "C:/Users/a/Documents/lienhe.docx", 12,
                   {"phone": 1, "email": 2})]))
    sc.append(("B5 Xóa 5 tệp", "benign",
               [ev("file_deleted", i, f"C:/Users/a/Downloads/x{i}.tmp") for i in range(5)]))
    sc.append(("B6 Tải về tệp zip không chứa PII", "benign",
               [ev("file_created", 0, "C:/Users/a/Downloads/tailieu.zip")]))
    sc.append(("B7 Trình duyệt mở tệp và có kết nối mạng", "benign",
               [ev("process_net", 0, proc="chrome.exe", pid=99,
                   files=["C:/Users/a/Downloads/a.csv"], remote=["142.250.1.1"])]))
    return sc


def main():
    cfg = load_config()
    rows, tp = [], dict(tp=0, fp=0, fn=0, tn=0)
    for name, label, events in S():
        engine, alerts, first = RiskEngine(cfg), [], None
        for e in events:
            for a in engine.evaluate(e):
                if a["score"] >= cfg["thresholds"]["alert_min"]:
                    alerts.append(a)
                    first = first if first is not None else e["ts"] - events[0]["ts"]
        flagged = bool(alerts)
        key = ("tp" if flagged else "fn") if label == "malicious" else ("fp" if flagged else "tn")
        tp[key] += 1
        best = max(alerts, key=lambda a: a["score"]) if alerts else None
        rows.append((name, label, "CÓ" if flagged else "không",
                     f"{best['rule']} ({best['score']})" if best else "-",
                     f"{first:.1f}s" if first is not None else "-", key.upper()))
    p = tp["tp"] / (tp["tp"] + tp["fp"]) if tp["tp"] + tp["fp"] else 0
    r = tp["tp"] / (tp["tp"] + tp["fn"]) if tp["tp"] + tp["fn"] else 0
    lines = ["# Kết quả kịch bản mô phỏng (chỉ luật, không LLM)", "",
             "| Kịch bản | Nhãn | Có cảnh báo | Luật (điểm) | Thời gian tới cảnh báo | Kết quả |",
             "|---|---|---|---|---|---|"]
    lines += ["| " + " | ".join(map(str, row)) + " |" for row in rows]
    lines += ["", f"TP={tp['tp']} FP={tp['fp']} FN={tp['fn']} TN={tp['tn']}  →  "
              f"Precision {p:.2f}, Recall {r:.2f}", "",
              "> Các kịch bản do tác giả viết cùng lúc với luật nên kết quả chỉ chứng minh "
              "pipeline hoạt động đúng thiết kế. Để thuyết phục, cần bổ sung thử nghiệm "
              "thật trên máy ảo và kịch bản do người khác thiết kế."]
    out = ROOT / "data" / "eval" / "scenario_report.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    print(f"\nĐã ghi: {out}")


if __name__ == "__main__":
    main()
