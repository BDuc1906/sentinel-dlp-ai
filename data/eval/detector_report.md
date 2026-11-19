# Báo cáo đánh giá bộ phát hiện PII (dữ liệu giả lập)

Seed 2026; 200 văn bản dương tính mỗi loại + 400 văn bản âm tính chứa nhiều số dễ nhầm.

| Loại | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| CCCD (12 số) | 200 | 2 | 0 | 0.990 | 1.000 | 0.995 |
| Số điện thoại | 200 | 2 | 0 | 0.990 | 1.000 | 0.995 |
| Số thẻ ngân hàng | 200 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Email | 200 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| CMND (9 số) | 200 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Mã số thuế | 200 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Số tài khoản | 200 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Mật khẩu/khóa bí mật | 200 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Khóa API (API Key) | 200 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Chuỗi kết nối CSDL (Database URI) | 200 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Bảng lương / Dữ liệu tài chính | 200 | 0 | 0 | 1.000 | 1.000 | 1.000 |

**Micro:** Precision 0.998, Recall 1.000, F1 0.999
**Văn bản âm tính bị báo nhầm:** 4/400 (1.0%)

> Lưu ý: dữ liệu do chính tác giả sinh ra nên kết quả chỉ mang tính kiểm thử hồi quy, chưa đại diện cho dữ liệu thật.