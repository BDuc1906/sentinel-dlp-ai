# BÁO CÁO ĐÁNH GIÁ PII DETECTOR TRÊN TẬP KIỂM THỬ ĐỘC LẬP (DOC + ENTITY SPAN)

- **Tổng số tài liệu kiểm thử độc lập:** `26` (đa định dạng `.txt`, `.csv`, `.json`, `.env`, `.log`, `.pem`, `.md` — tách biệt hoàn toàn khỏi `eval/synth.py`).

## 1. Ma trận nhầm lẫn cấp tài liệu (Document-Level Confusion Matrix)

| Thực tế \ Dự đoán | Có PII (Positive) | Sạch (Negative) |
|---|---|---|
| **Có PII (Actual Positive)** | TP = **15** | FN = **0** |
| **Sạch (Actual Negative)** | FP = **0** | TN = **11** |

- **Document Precision:** `100.00%` | **Recall:** `100.00%` | **F1-score:** `100.00%` | **False Positive Rate (FPR):** `0.00%`

## 2. Kết quả định vị từng thực thể & vị trí ký tự (Entity-Span Localization IoU >= 0.80)

- **Tổng thực thể kiểm chứng:** `TP = 58`, `FP = 0`, `FN = 0`
- **Entity-Span Precision:** `100.00%` | **Recall:** `100.00%` | **F1-score:** `100.00%`

| Loại PII | Doc TP | Doc FP | Doc FN | Doc TN | Span TP | Span FP | Span FN | Span F1 |
|---|---|---|---|---|---|---|---|---|
| CCCD (12 số) (`cccd`) | 5 | 0 | 0 | 21 | 6 | 0 | 0 | 1.000 |
| CMND (9 số) (`cmnd`) | 2 | 0 | 0 | 24 | 3 | 0 | 0 | 1.000 |
| Số điện thoại (`phone`) | 8 | 0 | 0 | 18 | 9 | 0 | 0 | 1.000 |
| Email (`email`) | 6 | 0 | 0 | 20 | 7 | 0 | 0 | 1.000 |
| Số thẻ ngân hàng (`card`) | 2 | 0 | 0 | 24 | 2 | 0 | 0 | 1.000 |
| Số tài khoản (`bank`) | 4 | 0 | 0 | 22 | 5 | 0 | 0 | 1.000 |
| Mã số thuế (`mst`) | 3 | 0 | 0 | 23 | 4 | 0 | 0 | 1.000 |
| Địa chỉ cá nhân (`address`) | 6 | 0 | 0 | 20 | 7 | 0 | 0 | 1.000 |
| Khóa API (API Key) (`api_key`) | 5 | 0 | 0 | 21 | 8 | 0 | 0 | 1.000 |
| Chuỗi kết nối CSDL (Database URI) (`db_uri`) | 2 | 0 | 0 | 24 | 2 | 0 | 0 | 1.000 |
| Mật khẩu/khóa bí mật (`secret`) | 3 | 0 | 0 | 23 | 3 | 0 | 0 | 1.000 |
| Bảng lương / Dữ liệu tài chính (`payroll`) | 2 | 0 | 0 | 24 | 2 | 0 | 0 | 1.000 |

**Doc-Class Micro-Average:** Precision `100.00%`, Recall `100.00%`, F1 `100.00%`, FPR `0.00%`

## 3. Phân tích False Positive / False Negative & Sai lệch vị trí Span

- Không ghi nhận sai lệch cấp tài liệu hay cấp vị trí thực thể trên tập độc lập hiện tại.

> **Ghi chú phương pháp luận:** Bộ đánh giá này kiểm chứng cả nhãn tài liệu lẫn từng vị trí xuất hiện thực thể (`start`, `end`, `IoU >= 0.80`) trên dữ liệu tự biên soạn tách biệt khỏi `eval/synth.py`, không thay thế cho dữ liệu nhạy cảm thực địa chưa được kiểm thử.