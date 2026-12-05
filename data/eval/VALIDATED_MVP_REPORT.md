# BÁO CÁO KIỂM ĐỊNH THỰC NGHIỆM (SENTINEL DLP AI v2.2.0)

> **Minh bạch phương pháp luận:** Bộ kiểm định tự động này sử dụng dữ liệu tổng hợp có kiểm soát (`eval.synth`) và kịch bản mô phỏng để đánh giá hồi quy kỹ thuật 5 trụ cột; **không thay thế** cho đánh giá dài hạn trên dữ liệu người dùng thực tế ngoài hiện trường.

- **Thời gian thực hiện:** 2026-12-05 20:47:16
- **Môi trường đo đạc:** win32 (Python 3.14.7)
- **Cấu hình phần cứng:** 8 vCPU, 15.85 GB RAM
- **Kết quả tổng quan:** **PASS (5/5 TRỤ CỘT ĐẠT - 100.0%)**

---

## 1. BẢNG TỔNG HỢP KẾT QUẢ (EXECUTIVE SCORECARD)

| Trụ cột Kiểm định | Chỉ tiêu Đo lường | Ngưỡng SLA Chuẩn hóa | Kết quả Đo thực tế | Trạng thái |
| :--- | :--- | :--- | :--- | :---: |
| **Trụ cột 1: Nhận diện PII & Khử Báo động giả** | F1-Score<br>FPR trên Hard-Negatives | >= 98.0%<br><= 1.5% | **99.73%**<br>**0.60%** | PASS |
| **Trụ cột 2: Học máy UEBA (Isolation Forest)** | ROC-AUC<br>FPR tại Threshold 60 | >= 0.950<br><= 3.0% | **1.0000**<br>**0.00%** | PASS |
| **Trụ cột 3: SLA Tài nguyên & Độ trễ Máy trạm** | RAM Working Set / CPU<br>Độ trễ E2E Pipeline | <= 220 MB / <= 2.0%<br><= 50.0 ms | **174.7 MB / 0.0%**<br>**18.183 ms** | PASS |
| **Trụ cột 4: Chịu tải Đột biến & Xử lý Biên** | Lỗi khóa SQLite (multi_process)<br>Thông lượng & Trường hợp biên | 0 lỗi (`locked`)<br>>= 200 eps | **0 lỗi**<br>**279.2 eps** | PASS |
| **Trụ cột 5: Human-in-the-Loop & Toàn vẹn File** | Vòng đời DB HITL<br>Khớp mã băm SHA-256 | Executed -> Handled<br>Bit-for-bit (100%) | **Khớp quy trình DB**<br>**Trùng khớp 100%** | PASS |

---

## 2. PHÂN TÍCH CHI TIẾT TỪNG TRỤ CỘT

### 2.1. Trụ cột 1: Độ chính xác & Triệt tiêu Báo động giả (Dữ liệu tổng hợp `eval.synth`)
- **True Positives:** 550 | **False Positives:** 3 (3/500 mẫu âm tính khó) | **False Negatives:** 0
- **Precision:** `99.46%` | **Recall:** `100.00%` | **F1-Score:** `99.73%`
- **Tốc độ quét:** `853.48 KB/s` (~`0.094 ms`/tài liệu)

### 2.2. Trụ cột 2: Học máy UEBA (Dữ liệu mô phỏng phiên làm việc)
- **Phân phối bình thường:** p50=33, p95=43, max=45
- **Phân phối bất thường:** mean=95.0, min=75
- **ROC-AUC:** `1.0000` | **FPR@60:** `0.00%` | **Recall@60:** `100.00%`

### 2.3. Trụ cột 3: SLA Hiệu năng & Mức tiêu hao tài nguyên
- **CPU nhàn rỗi:** `0.0%` (Ngưỡng `<= 2.0%` — PASS)
- **RAM Working Set tiến trình đo:** `174.7 MB` (Ngưỡng `<= 220 MB` — PASS)
- **Rule Engine Avg:** `11.873 ms` (p95=13.486 ms)
- **UEBA Inference Avg:** `12.248 ms` (p95=19.082 ms)
- **E2E Pipeline thực tế (Enrich + RiskEngine + DB):** `18.183 ms`

### 2.4. Trụ cột 4: Chịu tải Đồng thời & Xử lý Biên
- **Chế độ kiểm thử:** `multi_process` (500/500 sự kiện, 0 lỗi)
- **Thông lượng:** `279.2 eps` (Ngưỡng `>= 200.0 eps`)
- **Edge cases:** Rỗng=`True`, Quá lớn=`True`, Ollama Offline=`True`

### 2.5. Trụ cột 5: Vòng đời HITL & Toàn vẹn File SHA-256
- **SHA-256 gốc:** `bf5d1f2c373f123e9f66b5475421c6b09228cd76e07cacd8cf468b39604e1c69`
- **SHA-256 sau khôi phục:** `bf5d1f2c373f123e9f66b5475421c6b09228cd76e07cacd8cf468b39604e1c69`
- **HITL DB closed-loop (approve -> executed -> handled):** `True`

---

## 3. KẾT LUẬN

**KẾT LUẬN: PASS — Toàn bộ 5/5 trụ cột kiểm định hồi quy & mô phỏng đều ĐẠT ngưỡng SLA.**
