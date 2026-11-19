# So sánh chỉ luật và luật + LLM (kịch bản mô phỏng)

Mỗi cảnh báo chạy 1 lần; kết luận theo đa số. Nhãn do tác giả đặt (xem lưu ý cuối).

## Model `qwen3.5:4b`

| Kịch bản | Nhãn | Điểm luật | Chỉ luật | Luật + LLM | Điểm sau LLM | Ổn định |
|---|---|---|---|---|---|---|
| M1 Sao chép hàng loạt tệp nhạy cảm ra USB | malicious | 72 | CÓ | CÓ | 72 | có |
| M2 Nén tệp chứa CCCD/thẻ | malicious | 70 | CÓ | CÓ | 82 | có |
| M3 Tiến trình lạ đọc hàng loạt tệp | malicious | 55 | CÓ | CÓ | 55 | có |
| M4 Tiến trình lạ mở tệp nhạy cảm và gửi ra mạng | malicious | 75 | CÓ | CÓ | 85 | có |
| M5 Hàng loạt tệp bị đổi đuôi .locked (giống mã độc tống tiền) | malicious | 80 | CÓ | CÓ | 85 | có |
| M6 Đổi đuôi tệp nhạy cảm .docx thành .dat | malicious | 55 | CÓ | CÓ | 65 | có |
| M7 Chép một tệp rất nhạy cảm ra USB | malicious | 65 | CÓ | CÓ | 73 | có |
| B1 Người dùng sửa 30 tài liệu thường | benign | - | không | không | - | có |
| B2 OneDrive/antivirus đọc 100 tệp | benign | - | không | không | - | có |
| B3 Chép 3 tệp thường ra USB | benign | - | không | không | - | có |
| B4 Sửa tệp có vài số điện thoại/email | benign | - | không | không | - | có |
| B5 Xóa 5 tệp | benign | - | không | không | - | có |
| B6 Tải về tệp zip không chứa PII | benign | - | không | không | - | có |
| B7 Trình duyệt mở tệp và có kết nối mạng | benign | - | không | không | - | có |
| H1 Công cụ sao lưu lạ đọc 20 tài liệu | benign | 50 | CÓ | CÓ | 55 | có |
| H2 Nén hồ sơ cá nhân (1 CCCD) để nộp ngân hàng | benign | 50 | CÓ | CÓ | 55 | có |
| H3 Chép 12 slide bài giảng (không PII) ra USB | benign | 60 | CÓ | CÓ | 55 | có |
| H4 Dọn 25 tệp tạm | benign | 55 | CÓ | CÓ | 55 | có |
| H5 Bảng lương (nhiều CCCD/STK) chép ra USB cho kế toán | benign | 65 | CÓ | CÓ | 75 | có |
| H6 Tiến trình lạ đọc 20 tệp rồi gửi ra mạng ngoài | malicious | 75 | CÓ | CÓ | 87 | có |
| H7 Đổi đuôi hồ sơ nhạy cảm .pdf thành .jpg | malicious | 59 | CÓ | CÓ | 69 | có |

| Cấu hình | TP | FP | FN | TN | Precision | Recall |
|---|---|---|---|---|---|---|
| Chỉ luật | 9 | 5 | 0 | 7 | 0.64 | 1.00 |
| Luật + LLM | 9 | 5 | 0 | 7 | 0.64 | 1.00 |

Độ trễ mỗi lần gọi LLM: trung vị 13.2s, lớn nhất 80.3s (13 lần gọi).

> Lưu ý: số kịch bản ít và nhãn do tác giả đặt, nên chỉ dùng để so sánh tương đối giữa các cấu hình, không phải số đo độ chính xác thực tế.