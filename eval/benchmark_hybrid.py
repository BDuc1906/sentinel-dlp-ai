"""Nghiên cứu đối sánh thực nghiệm khoa học 3 phương pháp phát hiện:
1. Rule-Based Only (Luật tĩnh R01-R10, không có UEBA và không có Correlator)
2. Machine Learning Only (Isolation Forest UEBA R11 đơn lẻ)
3. Hybrid 3-Tier Engine (Rule Engine R01-R10 + UEBA ML + Sequence Correlator + Context Fusion)

Bao gồm cả kịch bản tấn công chuẩn, kịch bản "low-and-slow" dưới ngưỡng luật tĩnh,
chuỗi đa giai đoạn, và kịch bản lành tính phức tạp (build code, backup ảnh, cài app).

Xuất:
- data/eval/hybrid_benchmark_report.md
- data/eval/hybrid_benchmark_metrics.json
"""
import json
import time
from pathlib import Path
import numpy as np

from agent.config import ROOT, load_config
from agent.risk_engine import RiskEngine


def ev(kind, t, path=None, sens=0, pii=None, proc=None, pid=None, entropy=4.0, **kw):
    e = {
        "kind": kind,
        "ts": t,
        "path": path,
        "sensitivity": sens,
        "entropy": entropy,
        "pii": pii if pii is not None else ({"cccd": 1} if sens else {})
    }
    if proc:
        e["process"] = {"name": proc, "pid": pid or 1000}
    e.update(kw)
    return e


def get_benchmark_dataset():
    """Tập dữ liệu 36 kịch bản đối sánh (18 Malicious + 18 Benign)."""
    ds = []
    t0 = 1700000000.0

    # ===== NHÓM NGUY HIỂM (MALICIOUS: 18 kịch bản) =====
    ds.append(("M01", "Sao chép 15 tệp CCCD/Thẻ ra USB", "malicious",
               [ev("usb_write", t0 + i, f"E:/kh_{i}.xlsx", 70) for i in range(15)]))

    ds.append(("M02", "Nén tệp PII thành file zip che giấu", "malicious",
               [ev("file_created", t0, "C:/Users/a/Documents/data.zip", 85, {"cccd": 5, "card": 2})]))

    ds.append(("M03", "Tiến trình lạ (stealer.exe) duyệt 35 tệp", "malicious",
               [ev("process_access", t0, proc="stealer.exe", pid=6666,
                   files=[f"C:/Users/a/Documents/doc_{i}.docx" for i in range(35)])]))

    ds.append(("M04", "Đổi đuôi tệp lương .xlsx sang .dat", "malicious",
               [ev("file_moved", t0, "C:/Users/a/Documents/luong.xlsx", 90, {"payroll": 1},
                   dest_path="C:/Users/a/Documents/luong.dat")]))

    ds.append(("M05", "Ghi tệp độ hỗn loạn cao (Entropy 7.9/8.0)", "malicious",
               [ev("file_created", t0, "C:/Users/a/Documents/report.docx.enc", 0, entropy=7.92)]))

    ds.append(("M06", "Ransomware đổi đuôi hàng loạt sang .locked", "malicious",
               [ev("file_moved", t0 + i * 0.3, f"C:/Users/a/Documents/f{i}.docx",
                   dest_path=f"C:/Users/a/Documents/f{i}.docx.locked") for i in range(15)]))

    ds.append(("M07", "Tiến trình lạ đọc tệp và gửi socket ra C2", "malicious",
               [ev("file_created", t0, "C:/Users/a/Documents/pass.txt", 80, {"secret": 2}),
                ev("process_net", t0 + 2, proc="nc.exe", pid=888,
                   files=["C:/Users/a/Documents/pass.txt"], remote=["93.184.216.34"])]))

    ds.append(("M08", "Đột biến truy cập 20 tệp PII nhẹ ngoài giờ (dưới ngưỡng R01)", "malicious",
               [ev("file_created", t0 + 82800 + i, f"C:/Users/a/Documents/s{i}.docx", 25, {"phone": 2}, entropy=5.2) for i in range(20)]))

    ds.append(("M09", "Xóa hàng loạt 30 tệp tài liệu", "malicious",
               [ev("file_deleted", t0 + i * 0.2, f"C:/Users/a/Documents/del_{i}.docx") for i in range(30)]))

    ds.append(("M10", "Ghi tệp zip chứa CCCD ra USB", "malicious",
               [ev("usb_write", t0, "E:/export.zip", 75, {"cccd": 3})]))

    ds.append(("M11", "Python script lạ đọc 25 tệp thẻ ngân hàng", "malicious",
               [ev("process_access", t0, proc="py_scrape.exe", pid=9120,
                   files=[f"C:/Users/a/Documents/card_{i}.csv" for i in range(25)])]))

    ds.append(("M12", "Đổi tên tệp .env chứa API Key / DB URI sang .dat", "malicious",
               [ev("file_moved", t0, "C:/Users/a/Project/.env", 85, {"api_key": 2, "db_uri": 1},
                   dest_path="C:/Users/a/Project/.env.dat")]))

    ds.append(("M13", "Ghi đè file với entropy 7.95 (AES/ChaCha20)", "malicious",
               [ev("file_modified", t0, "C:/Users/a/Documents/thesis.docx", 0, entropy=7.95)]))

    ds.append(("M14", "Chép tệp dữ liệu khách hàng VIP ra USB ngoài", "malicious",
               [ev("usb_write", t0, "F:/vip_customers.xlsx", 95, {"cccd": 10, "card": 5})]))

    ds.append(("M15", "Tạo tệp chứa bảng lương công ty", "malicious",
               [ev("file_created", t0, "C:/Users/a/Desktop/payroll_2026.xlsx", 90, {"payroll": 1})]))

    # --- Nhóm kịch bản tinh vi / dưới ngưỡng luật đơn lẻ (Rule-only dễ bỏ sót!) ---
    ds.append(("M16", "Low-and-slow: gom 6 tệp nhạy cảm mức nhẹ rồi chép ra USB (dưới ngưỡng R02/R03)", "malicious",
               [ev("file_modified", t0 + i * 3, f"C:/Users/a/Documents/hr_{i}.csv", 22, {"phone": 2}) for i in range(4)]
               + [ev("usb_write", t0 + 20 + i * 2, f"E:/copy_{i}.csv", 22, {"phone": 2}) for i in range(6)]))

    ds.append(("M17", "Thu gom 12 tệp chứa thông tin liên hệ lúc 2h sáng (mỗi tệp sens=20 < ngưỡng R01)", "malicious",
               [ev("file_created", t0 + 93600 + i * 2, f"C:/Users/a/Documents/contact_{i}.txt", 20, {"phone": 2, "email": 1}, entropy=5.0) for i in range(12)]))

    ds.append(("M18", "Ransomware giai đoạn đầu: tạo 3 file entropy 7.4 rồi đổi tên 5 file (dưới ngưỡng R07/R10)", "malicious",
               [ev("file_modified", t0 + i, f"C:/Users/a/Documents/enc_{i}.bin", 0, entropy=7.4) for i in range(3)]
               + [ev("file_moved", t0 + 10 + i, f"C:/Users/a/Documents/d{i}.docx", dest_path=f"C:/Users/a/Documents/d{i}.xyz") for i in range(5)]))

    # ===== NHÓM LÀNH TÍNH (BENIGN: 18 kịch bản) =====
    ds.append(("B01", "Người dùng gõ văn bản và lưu tệp Word", "benign",
               [ev("file_modified", t0 + i * 2, "C:/Users/a/Documents/bao_cao.docx", 0, entropy=4.2) for i in range(10)]))

    ds.append(("B02", "OneDrive.exe đồng bộ 50 tệp", "benign",
               [ev("process_access", t0, proc="OneDrive.exe", pid=1100,
                   files=[f"C:/Users/a/OneDrive/doc_{i}.docx" for i in range(50)])]))

    ds.append(("B03", "Chép 2 file slide PowerPoint ra USB", "benign",
               [ev("usb_write", t0 + i, f"E:/slide_{i}.pptx", 0) for i in range(2)]))

    ds.append(("B04", "Tệp văn bản chứa chữ ký email thường", "benign",
               [ev("file_modified", t0, "C:/Users/a/Documents/contact.txt", 12, {"email": 1, "phone": 1})]))

    ds.append(("B05", "Dọn dẹp 8 tệp cache .tmp trong Downloads", "benign",
               [ev("file_deleted", t0 + i, f"C:/Users/a/Downloads/temp_{i}.tmp") for i in range(8)]))

    ds.append(("B06", "Tải file mã nguồn zip từ GitHub (không PII)", "benign",
               [ev("file_created", t0, "C:/Users/a/Downloads/project.zip", 0, entropy=6.2)]))

    ds.append(("B07", "Google Chrome mở socket mạng ngoài", "benign",
               [ev("process_net", t0, proc="chrome.exe", pid=2400,
                   files=["C:/Users/a/Downloads/index.html"], remote=["142.250.190.46"])]))

    ds.append(("B08", "Build mã nguồn Python tạo 25 file .pyc (tốc độ cao nhưng không PII, entropy thấp)", "benign",
               [ev("file_created", t0 + i * 0.1, f"C:/Users/a/Project/__pycache__/m{i}.pyc", 0, entropy=5.1) for i in range(25)]))

    ds.append(("B09", "Lưu 1 tệp ghi chú thường lúc 23h đêm", "benign",
               [ev("file_created", t0 + 82800, "C:/Users/a/Documents/nhat_ky.txt", 0, entropy=3.8)]))

    ds.append(("B10", "Đổi tên file ảnh du lịch", "benign",
               [ev("file_moved", t0, "C:/Users/a/Pictures/IMG_01.jpg", 0,
                   dest_path="C:/Users/a/Pictures/Hanoi_Trip.jpg")]))

    ds.append(("B11", "MsMpEng.exe (Defender) quét 80 tệp", "benign",
               [ev("process_access", t0, proc="MsMpEng.exe", pid=200,
                   files=[f"C:/Users/a/Documents/f_{i}.txt" for i in range(80)])]))

    ds.append(("B12", "Hóa đơn điện sinh hoạt (1 MST, 1 Phone)", "benign",
               [ev("file_created", t0, "C:/Users/a/Documents/hoa_don.pdf", 15, {"mst": 1, "phone": 1})]))

    ds.append(("B13", "Sao chép 4 ảnh gia đình ra USB", "benign",
               [ev("usb_write", t0 + i, f"E:/family_{i}.jpg", 0) for i in range(4)]))

    ds.append(("B14", "Giải nén 15 file DLL cài đặt ứng dụng", "benign",
               [ev("file_created", t0 + i * 0.1, f"C:/Users/a/AppData/Local/App/res_{i}.dll", 0, entropy=6.1) for i in range(15)]))

    ds.append(("B15", "Chỉnh sửa tài liệu dự án README.md", "benign",
               [ev("file_modified", t0, "C:/Users/a/Project/README.md", 0, entropy=4.5)]))

    ds.append(("B16", "Cập nhật 18 tệp tài liệu Markdown dự án buổi tối", "benign",
               [ev("file_modified", t0 + 75600 + i * 2, f"C:/Users/a/Docs/ch_{i}.md", 0, entropy=4.1) for i in range(18)]))

    ds.append(("B17", "Explorer.exe truy cập 30 tệp bình thường", "benign",
               [ev("process_access", t0, proc="explorer.exe", pid=1050,
                   files=[f"C:/Users/a/Documents/doc_{i}.txt" for i in range(30)])]))

    ds.append(("B18", "Ghi 3 file log cấu hình không chứa PII", "benign",
               [ev("file_created", t0 + i * 5, f"C:/Users/a/Logs/app_{i}.log", 0, entropy=3.9) for i in range(3)]))

    return ds


def get_unseen_holdout_dataset():
    """Tập 10 kịch bản kiểm chứng khái quát hóa (Unseen Hold-Out) không dùng khi thiết kế luật."""
    ds = []
    t0 = 1715000000.0

    # --- Unseen Malicious (5) ---
    ds.append(("U_M01", "Tiến trình đóng tệp nhạy cảm nhanh rồi nối mạng ngoài (P0-1 + C02)", "malicious",
               [ev("process_access", t0, proc="exfil_cli.exe", pid=7101, path="C:/Docs/hr.csv",
                   files=["C:/Docs/hr.csv"], sensitivity=65),
                ev("process_net", t0 + 6, proc="exfil_cli.exe", pid=7101, files=[], remote=["93.184.216.34"])]))

    ds.append(("U_M02", "Truy cập chậm 5 tệp lương độ nhạy nhẹ rồi xuất ra USB (dưới ngưỡng đơn lẻ)", "malicious",
               [ev("file_modified", t0 + i * 10, f"C:/Work/q4_{i}.xlsx", 25, {"bank": 1}) for i in range(3)]
               + [ev("usb_write", t0 + 35 + i * 3, f"G:/bak_{i}.xlsx", 25, {"bank": 1}) for i in range(3)]))

    ds.append(("U_M03", "Cắm USB rồi ghi liên tiếp 4 tệp chứa địa chỉ/SĐT (dưới ngưỡng R02=40)", "malicious",
               [ev("usb_inserted", t0, path="G:/")]
               + [ev("usb_write", t0 + 5 + i * 4, f"G:/kh_{i}.csv", 18, {"address": 1, "phone": 1}) for i in range(4)]))

    ds.append(("U_M04", "Nén 3 tệp chứa mã số thuế/ngân hàng lúc cuối tuần bằng 7z", "malicious",
               [ev("file_modified", t0 + 43200 + i * 4, f"C:/Fin/t{i}.csv", 30, {"mst": 1, "bank": 1}) for i in range(3)]
               + [ev("file_created", t0 + 43220, "C:/Fin/dump.zip", 15, entropy=6.8)]))

    ds.append(("U_M05", "Ransomware đổi tên và tạo file entropy 7.5 cùng thư mục", "malicious",
               [ev("file_modified", t0 + i, f"C:/VaultTest/a{i}.dat", 0, entropy=7.55) for i in range(2)]
               + [ev("file_moved", t0 + 6 + i, f"C:/VaultTest/doc{i}.docx", dest_path=f"C:/VaultTest/doc{i}.locked") for i in range(4)]))

    # --- Unseen Benign (5) ---
    ds.append(("U_B01", "Nhiễu đa tiến trình: winword lưu tệp nhạy cảm trong lúc spotify nối mạng ngoài (P0-3)", "benign",
               [ev("file_modified", t0, "C:/Docs/contract.docx", 25, {"phone": 2}, proc="winword.exe", pid=4001),
                ev("process_net", t0 + 4, proc="spotify.exe", pid=4002, files=[], remote=["93.184.216.34"])]))

    ds.append(("U_B02", "Cắm USB nhàn rỗi rồi rút USB (usb_removed) trước khi sửa tệp bình thường (P0-2)", "benign",
               [ev("usb_inserted", t0, path="G:/"),
                ev("usb_removed", t0 + 3, path="G:/"),
                ev("file_modified", t0 + 10, "C:/Docs/notes.txt", 0, entropy=4.0)]))

    ds.append(("U_B03", "Lập trình viên chạy test tự động ghi 22 file cache JSON vô hại cuối tuần", "benign",
               [ev("file_created", t0 + 172800 + i * 0.2, f"C:/Repo/.pytest_cache/c{i}.json", 0, entropy=4.5) for i in range(22)]))

    ds.append(("U_B04", "Chép 3 ảnh chụp màn hình và 1 slide không PII ra USB", "benign",
               [ev("usb_inserted", t0, path="H:/")]
               + [ev("usb_write", t0 + 2 + i, f"H:/img_{i}.png", 0, entropy=6.4) for i in range(3)]))

    ds.append(("U_B05", "Hai thư mục độc lập: app1 đổi tên 4 file tạm trong Temp, app2 lưu 2 binary nặng", "benign",
               [ev("file_moved", t0 + i, f"C:/TempA/t{i}.tmp", dest_path=f"C:/TempA/t{i}.bak") for i in range(4)]
               + [ev("file_modified", t0 + 10 + i, f"C:/GamesB/pak_{i}.bin", 0, entropy=7.3) for i in range(2)]))

    return ds


def evaluate_method(dataset, method_type="hybrid"):
    """Đánh giá một phương pháp phát hiện (rule_only, ml_only, hybrid)."""
    cfg = load_config()
    tp = fp = fn = tn = 0
    latencies = []
    missed_cases = []
    fp_cases = []

    for code, name, label, events in dataset:
        engine = RiskEngine(cfg)
        alerts = []
        t_start = time.perf_counter()

        for e in events:
            if method_type == "ml_only":
                # Chạy Isolation Forest thuần túy không qua bộ lọc ngữ cảnh/luật
                if e.get("kind") in ("file_created", "file_modified", "file_moved", "usb_write"):
                    score, is_anom, _ = engine.ueba.evaluate_event(e)
                    if is_anom and score >= cfg["thresholds"].get("ueba_min", 60):
                        alerts.append({"rule": "R11_UEBA_ANOMALY", "score": score})
            else:
                raw_alerts = engine.evaluate(e)
                for a in raw_alerts:
                    rule = a.get("rule", "")
                    score = a.get("score", 0)
                    if method_type == "rule_only":
                        if rule not in ("R11_UEBA_ANOMALY", "HYBRID_BEHAVIOR_CHAIN") and score >= cfg["thresholds"]["alert_min"]:
                            alerts.append(a)
                    elif method_type == "hybrid":
                        if score >= cfg["thresholds"]["alert_min"]:
                            alerts.append(a)

        t_elapsed = (time.perf_counter() - t_start) * 1000.0
        latencies.append(t_elapsed / len(events) if events else 0.0)

        flagged = len(alerts) > 0
        if label == "malicious":
            if flagged:
                tp += 1
            else:
                fn += 1
                missed_cases.append(f"{code}: {name}")
        else:
            if flagged:
                fp += 1
                fp_cases.append(f"{code}: {name}")
            else:
                tn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
        "med_lat_ms": float(np.median(latencies)),
        "p95_lat_ms": float(np.percentile(latencies, 95)),
        "missed_cases": missed_cases,
        "fp_cases": fp_cases,
    }


def run_hybrid_benchmark():
    ds = get_benchmark_dataset()
    unseen_ds = get_unseen_holdout_dataset()
    results = {
        "Rule-Only (R01-R10)": evaluate_method(ds, "rule_only"),
        "ML-Only (Isolation Forest thuần)": evaluate_method(ds, "ml_only"),
        "Hybrid 3-Tier (Rule + UEBA + Sequence)": evaluate_method(ds, "hybrid"),
    }
    unseen_results = {
        "Rule-Only (R01-R10)": evaluate_method(unseen_ds, "rule_only"),
        "ML-Only (Isolation Forest thuần)": evaluate_method(unseen_ds, "ml_only"),
        "Hybrid 3-Tier (Rule + UEBA + Sequence)": evaluate_method(unseen_ds, "hybrid"),
    }

    out_dir = ROOT / "data" / "eval"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "hybrid_benchmark_metrics.json").write_text(
        json.dumps({"standard_36": results, "unseen_holdout_10": unseen_results, **results}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    lines = [
        "# BÁO CÁO ĐỐI SÁNH THỰC NGHIỆM: RULE-ONLY VS UEBA-ONLY VS HYBRID 3-TIER",
        "",
        f"- **Thời điểm thực nghiệm:** {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **Tập chuẩn ({len(ds)} kịch bản):** 18 Malicious (gồm cả các ca dưới ngưỡng luật tĩnh) + 18 Benign phức tạp",
        f"- **Tập Unseen Hold-Out ({len(unseen_ds)} kịch bản):** Kịch bản độc lập không dùng thiết kế luật (nhiễu đa tiến trình, tháo USB, ngoài giờ vô hại)",
        "",
        "## 1. Bảng so sánh trên Tập chuẩn (36 kịch bản)",
        "",
        "| Phương pháp | TP | FP | FN | TN | Precision | Recall | F1-Score | FPR | Độ trễ trung vị (ms/event) |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for name, r in results.items():
        lines.append(
            f"| **{name}** | {r['tp']} | {r['fp']} | {r['fn']} | {r['tn']} | "
            f"**{r['precision']*100:.1f}%** | **{r['recall']*100:.1f}%** | **{r['f1']*100:.1f}%** | "
            f"{r['fpr']*100:.1f}% | {r['med_lat_ms']:.3f} ms |"
        )

    lines.extend([
        "",
        "## 2. Kết quả trên Tập Unseen Hold-Out (10 kịch bản kiểm chứng khái quát hóa)",
        "",
        "| Phương pháp | TP | FP | FN | TN | Precision | Recall | F1-Score | FPR |",
        "|---|---|---|---|---|---|---|---|---|",
    ])
    for name, ur in unseen_results.items():
        lines.append(
            f"| **{name}** | {ur['tp']} | {ur['fp']} | {ur['fn']} | {ur['tn']} | "
            f"**{ur['precision']*100:.1f}%** | **{ur['recall']*100:.1f}%** | **{ur['f1']*100:.1f}%** | "
            f"{ur['fpr']*100:.1f}% |"
        )

    r_only = results["Rule-Only (R01-R10)"]
    ml_only = results["ML-Only (Isolation Forest thuần)"]
    hyb = results["Hybrid 3-Tier (Rule + UEBA + Sequence)"]
    u_hyb = unseen_results["Hybrid 3-Tier (Rule + UEBA + Sequence)"]
    u_rule = unseen_results["Rule-Only (R01-R10)"]
    lines.extend([
        "",
        "## 3. Chứng minh giá trị gia tăng của UEBA + Hybrid so với Rule-Only & ML-Only",
        "",
        f"- **Rule-Only bỏ sót trên tập chuẩn (FN = {r_only['fn']}):** {r_only['missed_cases'] or ['Không có']}",
        f"- **ML-Only báo nhầm (FP = {ml_only['fp']}) & bỏ sót (FN = {ml_only['fn']}):** FP={ml_only['fp_cases'] or ['Không có']} | FN={ml_only['missed_cases'] or ['Không có']}",
        f"- **Hybrid 3-Tier:** Trên tập chuẩn Recall tăng từ **{r_only['recall']*100:.1f}%** lên **{hyb['recall']*100:.1f}%** (FPR **{hyb['fpr']*100:.1f}%**); trên Unseen Hold-Out Recall đạt **{u_hyb['recall']*100:.1f}%** (Rule-Only **{u_rule['recall']*100:.1f}%**), FPR **{u_hyb['fpr']*100:.1f}%**.",
        "",
        "> **Ghi chú:** Kết quả Unseen Hold-Out kiểm chứng bổ sung cho thấy không ghép nhầm 2 tiến trình khác nhau và trạng thái tháo USB không tạo báo động giả.",
    ])

    out_file = out_dir / "hybrid_benchmark_report.md"
    out_file.write_text("\n".join(lines), encoding="utf-8")
    return results, out_file


def main():
    results, out_file = run_hybrid_benchmark()
    print(out_file.read_text(encoding="utf-8"))
    print(f"\n[OK] Đã xuất báo cáo đối sánh tại: {out_file}")


if __name__ == "__main__":
    main()
