# Gợi ý nội dung báo cáo đồ án

Tài liệu này là khung để bạn viết, không phải văn bản để chép nguyên. Mọi mã kỹ thuật và điều luật
cần được đối chiếu lại với nguồn gốc trước khi trích dẫn.

## 1. Cơ sở lý thuyết (đề xuất mục)

1. **DLP (Data Loss Prevention):** ba trạng thái dữ liệu (đang lưu, đang truyền, đang dùng), DLP
   dựa trên nội dung và dựa trên ngữ cảnh. Dự án này thuộc nhóm DLP đầu cuối (endpoint) trên dữ liệu đang lưu.
2. **Phát hiện hành vi bất thường (UEBA/anomaly detection):** luật có ngưỡng so với mô hình học từ hành vi nền.
   Dự án hiện dùng luật; nêu rõ đây là lựa chọn có chủ đích (xác định, giải thích được, đo được).
3. **Nhận diện dữ liệu cá nhân:** regex kết hợp kiểm tra hợp lệ (Luhn cho thẻ, mã tỉnh và năm sinh cho CCCD),
   so với NER. Nêu lý do kết hợp ngữ cảnh (từ khóa "STK", "MST"...) để giảm báo nhầm.
4. **Agent dùng LLM:** vòng lặp quan sát, suy luận, hành động; vì sao LLM chỉ giải thích và chỉnh điểm
   nhẹ thay vì tự quyết định (an toàn, kiểm soát được, mô hình nhỏ chạy cục bộ kém ổn định).

## 2. Ánh xạ MITRE ATT&CK (gợi ý, cần đối chiếu trên attack.mitre.org)

| Luật | Hành vi | Kỹ thuật gợi ý |
|---|---|---|
| R01 | Tệp chứa nhiều PII | Tín hiệu nền, không ánh xạ trực tiếp |
| R02, R03 | Ghi/chép hàng loạt ra USB | T1052 Exfiltration Over Physical Medium (T1052.001 qua USB) |
| R04 | Nén dữ liệu nhạy cảm | T1560 Archive Collected Data; T1074 Data Staged |
| R05 | Tiến trình lạ đọc hàng loạt tệp | T1005 Data from Local System; T1119 Automated Collection |
| R06 | Đổi đuôi tệp nhạy cảm | T1036 Masquerading |
| R07 | Hàng loạt tệp đổi sang cùng đuôi lạ | T1486 Data Encrypted for Impact |
| R08 | Xóa hàng loạt | T1485 Data Destruction |
| R09 | Tiến trình lạ mở tệp và kết nối ra ngoài | T1041 Exfiltration Over C2 Channel |

## 3. Khía cạnh pháp lý và quyền riêng tư

- Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15 có hiệu lực từ 01/01/2026 và Nghị định 356/2025/NĐ-CP hướng
  dẫn thi hành (có hiệu lực cùng ngày) là căn cứ hiện hành; Nghị định 13/2023/NĐ-CP đã được thay thế, chỉ
  nên nhắc như tiền thân. Dữ liệu như CCCD, số tài khoản thuộc nhóm cần bảo vệ chặt. Đọc văn bản gốc và chỉ
  trích điều khoản bạn đã kiểm tra, vì nhiều chi tiết còn nằm ở văn bản hướng dẫn.
- Chính công cụ này xử lý dữ liệu cá nhân: nêu các biện pháp đã làm (chạy cục bộ, không lưu giá trị gốc,
  chỉ lưu số lượng và bản đã che, hành động nguy hiểm cần người dùng duyệt) và những gì chưa làm
  (chưa có cơ chế đồng ý, chưa mã hóa cơ sở dữ liệu).

## 4. Mô hình mối đe dọa (nên có một mục riêng)

| Đối tượng | Khả năng | Hiện trạng |
|---|---|---|
| Người dùng vô ý (gửi nhầm, chép USB) | Thấp | Phát hiện bằng R01, R02, R03 |
| Nhân viên có ý đồ lấy dữ liệu | Trung bình | R03, R04, R06; né được bằng cách chia nhỏ, hoặc dùng trình duyệt tải lên web |
| Mã độc cùng quyền người dùng | Cao | Có thể tắt agent, sửa `agent.db` hoặc `config.json`. Chưa có chống can thiệp |
| Mã độc tống tiền | Cao | R07 phát hiện đổi đuôi hàng loạt; chưa phát hiện kiểu ghi đè tại chỗ không đổi đuôi |

Các điểm yếu cần nêu thẳng:

- `trusted_processes` có trình duyệt: tải dữ liệu lên web qua trình duyệt không bị R05/R09 bắt.
- Dashboard chạy ở localhost, không có xác thực; bất kỳ tiến trình nào cùng máy đều ghi được vào SQLite
  (kể cả tự "duyệt" hành động).
- Nội dung gửi cho LLM gồm tên tệp và đường dẫn do người dùng kiểm soát, nên có nguy cơ tiêm lệnh
  (prompt injection) qua tên tệp. Biện pháp hiện có: kẹp điểm ±15 và danh sách hành động trắng. Đây là
  lập luận tốt cho việc vì sao LLM không được tự thực thi.
- Hàng đợi sự kiện đầy thì bỏ sự kiện mới mà không báo; quét tiến trình theo chu kỳ nên bỏ sót tiến trình ngắn.

## 5. Kế hoạch đánh giá (để kết quả có sức thuyết phục)

1. **Bộ phát hiện PII:** giữ báo cáo hiện tại như kiểm thử hồi quy; thêm tập tài liệu thật đã ẩn danh hoặc
   do người khác soạn, có cả tài liệu tiếng Việt không dấu và định dạng số lộn xộn.
2. **Kịch bản hành vi:** nhờ một người khác viết kịch bản và nhãn (không xem luật trước); chạy trên máy ảo
   Windows với hành vi thật (robocopy ra USB, 7-Zip, đổi đuôi hàng loạt bằng PowerShell).
3. **Báo nhầm trong sử dụng thường ngày:** chạy agent 1 đến 3 ngày trên máy dùng bình thường, đếm cảnh báo
   mỗi giờ và tỉ lệ người dùng đánh dấu "báo động giả". `eval/compare_llm.py` đã có nhóm kịch bản H1 đến H5
   là tình huống lành tính mà luật hiện báo nhầm; đây là chỗ cần cải thiện và là chỗ LLM có thể có giá trị.
4. **So sánh cấu hình:** chỉ luật, luật + LLM, và 2 đến 3 model (`--model` lặp lại). Báo cáo cả độ trễ
   và độ ổn định giữa các lần chạy, không chỉ độ chính xác.
5. **Hiệu năng:** CPU và RAM khi nhàn rỗi và khi có đợt ghi tệp lớn; thời gian từ sự kiện đến cảnh báo.

## 6. Phần "giới hạn và hướng phát triển"

Đã xử lý trong phiên bản này: đọc PDF có lớp chữ, quét tiến trình ở luồng riêng, khôi phục tệp cách ly,
bỏ cảnh báo trùng R01/R04, vùng theo dõi nằm trong `data/` không còn bị bỏ qua nhầm.

Còn lại: OCR cho PDF scan và ảnh, NER tiếng Việt cho họ tên và địa chỉ, theo dõi clipboard và tải lên qua
trình duyệt, Sysmon/ETW thay cho quét định kỳ, mô hình hành vi nền (Isolation Forest) để thay một phần ngưỡng
cố định, chống can thiệp cho agent, xác thực cho dashboard.
