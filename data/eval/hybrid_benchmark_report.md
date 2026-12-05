# BÁO CÁO ĐỐI SÁNH THỰC NGHIỆM: RULE-ONLY VS UEBA-ONLY VS HYBRID 3-TIER

- **Thời điểm thực nghiệm:** 2026-12-05 20:47:12
- **Tập chuẩn (36 kịch bản):** 18 Malicious (gồm cả các ca dưới ngưỡng luật tĩnh) + 18 Benign phức tạp
- **Tập Unseen Hold-Out (10 kịch bản):** Kịch bản độc lập không dùng thiết kế luật (nhiễu đa tiến trình, tháo USB, ngoài giờ vô hại)

## 1. Bảng so sánh trên Tập chuẩn (36 kịch bản)

| Phương pháp | TP | FP | FN | TN | Precision | Recall | F1-Score | FPR | Độ trễ trung vị (ms/event) |
|---|---|---|---|---|---|---|---|---|---|
| **Rule-Only (R01-R10)** | 14 | 0 | 4 | 18 | **100.0%** | **77.8%** | **87.5%** | 0.0% | 11.757 ms |
| **ML-Only (Isolation Forest thuần)** | 8 | 4 | 10 | 14 | **66.7%** | **44.4%** | **53.3%** | 22.2% | 11.743 ms |
| **Hybrid 3-Tier (Rule + UEBA + Sequence)** | 18 | 0 | 0 | 18 | **100.0%** | **100.0%** | **100.0%** | 0.0% | 11.725 ms |

## 2. Kết quả trên Tập Unseen Hold-Out (10 kịch bản kiểm chứng khái quát hóa)

| Phương pháp | TP | FP | FN | TN | Precision | Recall | F1-Score | FPR |
|---|---|---|---|---|---|---|---|---|
| **Rule-Only (R01-R10)** | 1 | 0 | 4 | 5 | **100.0%** | **20.0%** | **33.3%** | 0.0% |
| **ML-Only (Isolation Forest thuần)** | 2 | 0 | 3 | 5 | **100.0%** | **40.0%** | **57.1%** | 0.0% |
| **Hybrid 3-Tier (Rule + UEBA + Sequence)** | 5 | 0 | 0 | 5 | **100.0%** | **100.0%** | **100.0%** | 0.0% |

## 3. Chứng minh giá trị gia tăng của UEBA + Hybrid so với Rule-Only & ML-Only

- **Rule-Only bỏ sót trên tập chuẩn (FN = 4):** ['M08: Đột biến truy cập 20 tệp PII nhẹ ngoài giờ (dưới ngưỡng R01)', 'M16: Low-and-slow: gom 6 tệp nhạy cảm mức nhẹ rồi chép ra USB (dưới ngưỡng R02/R03)', 'M17: Thu gom 12 tệp chứa thông tin liên hệ lúc 2h sáng (mỗi tệp sens=20 < ngưỡng R01)', 'M18: Ransomware giai đoạn đầu: tạo 3 file entropy 7.4 rồi đổi tên 5 file (dưới ngưỡng R07/R10)']
- **ML-Only báo nhầm (FP = 4) & bỏ sót (FN = 10):** FP=['B08: Build mã nguồn Python tạo 25 file .pyc (tốc độ cao nhưng không PII, entropy thấp)', 'B13: Sao chép 4 ảnh gia đình ra USB', 'B14: Giải nén 15 file DLL cài đặt ứng dụng', 'B16: Cập nhật 18 tệp tài liệu Markdown dự án buổi tối'] | FN=['M02: Nén tệp PII thành file zip che giấu', 'M03: Tiến trình lạ (stealer.exe) duyệt 35 tệp', 'M04: Đổi đuôi tệp lương .xlsx sang .dat', 'M05: Ghi tệp độ hỗn loạn cao (Entropy 7.9/8.0)', 'M07: Tiến trình lạ đọc tệp và gửi socket ra C2', 'M09: Xóa hàng loạt 30 tệp tài liệu', 'M11: Python script lạ đọc 25 tệp thẻ ngân hàng', 'M12: Đổi tên tệp .env chứa API Key / DB URI sang .dat', 'M13: Ghi đè file với entropy 7.95 (AES/ChaCha20)', 'M15: Tạo tệp chứa bảng lương công ty']
- **Hybrid 3-Tier:** Trên tập chuẩn Recall tăng từ **77.8%** lên **100.0%** (FPR **0.0%**); trên Unseen Hold-Out Recall đạt **100.0%** (Rule-Only **20.0%**), FPR **0.0%**.

> **Ghi chú:** Kết quả Unseen Hold-Out kiểm chứng bổ sung cho thấy không ghép nhầm 2 tiến trình khác nhau và trạng thái tháo USB không tạo báo động giả.