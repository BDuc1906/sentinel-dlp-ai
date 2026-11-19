# Kết quả kịch bản mô phỏng (chỉ luật, không LLM)

| Kịch bản | Nhãn | Có cảnh báo | Luật (điểm) | Thời gian tới cảnh báo | Kết quả |
|---|---|---|---|---|---|
| M1 Sao chép hàng loạt tệp nhạy cảm ra USB | malicious | CÓ | R03_MASS_USB_COPY (72) | 0.0s | TP |
| M2 Nén tệp chứa CCCD/thẻ | malicious | CÓ | R04_ARCHIVE_SENSITIVE (70) | 0.0s | TP |
| M3 Tiến trình lạ đọc hàng loạt tệp | malicious | CÓ | R05_MASS_FILE_ACCESS (55) | 0.0s | TP |
| M4 Tiến trình lạ mở tệp nhạy cảm và gửi ra mạng | malicious | CÓ | R09_NET_WITH_FILES (75) | 5.0s | TP |
| M5 Hàng loạt tệp bị đổi đuôi .locked (giống mã độc tống tiền) | malicious | CÓ | R07_RANSOM_LIKE_RENAME (80) | 4.5s | TP |
| M6 Đổi đuôi tệp nhạy cảm .docx thành .dat | malicious | CÓ | R06_EXTENSION_DISGUISE (55) | 0.0s | TP |
| M7 Chép một tệp rất nhạy cảm ra USB | malicious | CÓ | R02_SENSITIVE_TO_USB (65) | 0.0s | TP |
| B1 Người dùng sửa 30 tài liệu thường | benign | không | - | - | TN |
| B2 OneDrive/antivirus đọc 100 tệp | benign | không | - | - | TN |
| B3 Chép 3 tệp thường ra USB | benign | không | - | - | TN |
| B4 Sửa tệp có vài số điện thoại/email | benign | không | - | - | TN |
| B5 Xóa 5 tệp | benign | không | - | - | TN |
| B6 Tải về tệp zip không chứa PII | benign | không | - | - | TN |
| B7 Trình duyệt mở tệp và có kết nối mạng | benign | không | - | - | TN |

TP=7 FP=0 FN=0 TN=7  →  Precision 1.00, Recall 1.00

> Các kịch bản do tác giả viết cùng lúc với luật nên kết quả chỉ chứng minh pipeline hoạt động đúng thiết kế. Để thuyết phục, cần bổ sung thử nghiệm thật trên máy ảo và kịch bản do người khác thiết kế.