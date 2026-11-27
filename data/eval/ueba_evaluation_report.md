# BÁO CÁO ĐÁNH GIÁ THỰC NGHIỆM MÔ HÌNH UEBA (ISOLATION FOREST)

## 1. Môi trường và Thiết lập Kiểm thử
- **Mô hình:** Scikit-learn `IsolationForest` (n_estimators=150, contamination=0.03).
- **Bộ đặc trưng:** Schema Version 2.0 (20 đặc trưng số học bao phủ Thời gian, Tệp, PII, Entropy, USB).
- **Quy mô tập kiểm thử độc lập:** 100 kịch bản thực tế (50 kịch bản bình thường, 50 kịch bản rủi ro/tấn công).

## 2. Ma trận Nhầm lẫn (Confusion Matrix)

| Chỉ số | Giá trị | Ý nghĩa |
|---|---|---|
| **True Positives (TP)** | **50** | Phát hiện chính xác hành vi rủi ro |
| **False Positives (FP)** | **0** | Hành vi bình thường bị báo nhầm |
| **True Negatives (TN)** | **50** | Nhận diện chính xác hành vi bình thường |
| **False Negatives (FN)** | **0** | Bỏ sót hành vi rủi ro |

## 3. Hiệu năng Phát hiện & Độ trễ

| Tiêu chí | Kết quả thực nghiệm | Đánh giá |
|---|---|---|
| **Precision** | **100.00%** | Độ chuẩn xác trong số các cảnh báo |
| **Recall** | **100.00%** | Năng lực bao phủ các mẫu hành vi rủi ro |
| **F1-Score** | **100.00%** | Điểm cân bằng điều hòa giữa Precision và Recall |
| **Tỷ lệ báo động giả (FPR)** | **0.00%** | Tỷ lệ nhiễu cực thấp trên môi trường máy trạm |
| **Độ trễ trung vị (Latency)** | **11.610 ms** | Đảm bảo tính toán thời gian thực trong luồng Agent |
| **Độ trễ phân vị 95 (P95)** | **16.240 ms** | Không gây gián đoạn luồng I/O của hệ điều hành |

*Báo cáo được tự động tạo từ `eval/ueba_evaluate.py`.*
