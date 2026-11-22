# CHƯƠNG 1: TỔNG QUAN VỀ ĐỀ TÀI

## 1.1. Đặt vấn đề và tính cấp thiết của đề tài

Trong kỷ nguyên chuyển đổi số và bùng nổ dữ liệu hiện nay, thiết bị đầu cuối cá nhân (Endpoint - máy trạm chạy hệ điều hành Windows) đã trở thành trung tâm lưu trữ, xử lý của hầu hết các thông tin nhạy cảm: từ dữ liệu định danh công dân (CCCD/CMND, số tài khoản ngân hàng, mã số thuế), tài sản kỹ thuật số (mã khóa bí mật API Key, chuỗi kết nối cơ sở dữ liệu Database URI) cho đến dữ liệu tài chính doanh nghiệp (bảng lương, báo cáo tài chính nội bộ). 

Song hành với sự gia tăng về khối lượng dữ liệu là các mối đe dọa an ninh mạng ngày càng tinh vi và phức tạp:
1. **Nguy cơ rò rỉ dữ liệu nội bộ (Data Exfiltration):** Dữ liệu nhạy cảm dễ dàng bị sao chép trái phép ra các thiết bị lưu trữ ngoại vi (USB Flash Drive, ổ cứng di động), nén vào các tệp nén (`.zip`, `.rar`) để che giấu, hoặc bị tiến trình độc hại đọc ngầm và đẩy ra các máy chủ điều khiển C2 (Command & Control) trên Internet.
2. **Hiểm họa từ mã độc tống tiền (Ransomware):** Ransomware thế hệ mới sử dụng các thuật toán mã hóa hiện đại (AES-256, ChaCha20) với tốc độ cao, đổi đuôi hàng loạt tệp và làm biến đổi độ hỗn loạn byte (Shannon Entropy) của hệ thống tệp trong thời gian chỉ tính bằng giây, gây tê liệt dữ liệu người dùng.
3. **Yêu cầu tuân thủ pháp lý nghiêm ngặt:** Tại Việt Nam, **Nghị định số 13/2023/NĐ-CP** về Bảo vệ dữ liệu cá nhân đã chính thức có hiệu lực, quy định chế tài xử phạt rất nặng đối với các hành vi làm lộ lọt, rò rỉ dữ liệu cá nhân của công dân. Điều này đòi hỏi các giải pháp bảo vệ dữ liệu phải chủ động ngăn ngừa ngay tại nguồn.

Tuy nhiên, các giải pháp phòng chống thất thoát dữ liệu (DLP) và phát hiện phản ứng điểm cuối (EDR) thương mại hiện nay thường gặp phải các rào cản lớn:
- Chi phí bản quyền đắt đỏ, triển khai cồng kềnh, chủ yếu nhắm vào tập đoàn lớn có trung tâm SOC.
- **Vấn đề riêng tư và phụ thuộc Cloud:** Nhiều giải pháp giám sát đẩy toàn bộ log, thậm chí cả nội dung tệp lên đám mây của nhà cung cấp để phân tích, tiềm ẩn rủi ro lộ lọt dữ liệu thứ cấp (Secondary Data Leakage).
- **Hạn chế của mô hình AI đơn lẻ:** Việc phó mặc hoàn toàn cho các mô hình ngôn ngữ lớn (LLM) dẫn đến độ trễ lớn (Latency 1-5 giây/suy luận), gây đơ giật máy trạm và nguy cơ ảo giác (Hallucination) dẫn đến báo động oan cho phần mềm hợp pháp.

Xuất phát từ thực tiễn trên, đề tài: **"Xây dựng AI Agent cục bộ giúp bảo vệ dữ liệu và phát hiện hành vi rủi ro trên máy tính"** được nghiên cứu và phát triển nhằm mang lại một giải pháp an ninh điểm cuối toàn diện, gọn nhẹ, vận hành **100% cục bộ (Local-Only / Air-Gapped)**, đảm bảo quyền riêng tư tuyệt đối cho người dùng.

---

## 1.2. Mục tiêu nghiên cứu của đề tài

Đề tài tập trung giải quyết các mục tiêu khoa học và thực tiễn sau:
1. **Xây dựng động cơ phát hiện dữ liệu nhạy cảm đa định dạng (PII & Secret Detector):**
   - Hỗ trợ nhận diện dữ liệu chuẩn Việt Nam: CCCD 12 số (kèm kiểm tra đầu mã tỉnh và năm sinh), CMND 9 số, Mã số thuế doanh nghiệp, Số thẻ thanh toán quốc tế (thuật toán Luhn), Số tài khoản ngân hàng, Số điện thoại, Email.
   - Nhận diện các loại dữ liệu nhạy cảm cao trong môi trường CNTT và doanh nghiệp: API Key (OpenAI, GitHub, AWS, Google, Slack), Chuỗi kết nối Database URI (PostgreSQL, MongoDB, MySQL, Redis), Bảng lương doanh nghiệp (Payroll).
   - Quét xuyên định dạng: Văn bản thuần (`.txt`, `.csv`, `.md`, `.json`, `.sql`, `.env`, `.key`), tài liệu văn phòng (`.docx`, `.xlsx`, `.pdf`), tệp nén (`.zip`) và trích xuất chữ từ ảnh chụp qua **Windows Runtime Native OCR** không cần phụ thuộc Tesseract bên ngoài.
2. **Thiết kế kiến trúc động cơ kết hợp 2 tầng (Hybrid 2-Tier Risk Engine):**
   - *Tầng 1 (Rule-based Layer):* Lọc thô theo ma trận luật trạng thái R01–R10 (độ trễ < 0.1ms/event), xử lý tốc độ cao các hành vi rõ ràng (sao chép USB, nén tệp PII, đổi đuôi che giấu, entropy mã hóa cao).
   - *Tầng 2 (UEBA & AI Brain Layer):* Áp dụng học máy không giám sát **Isolation Forest** trích xuất vector đặc trưng 6 chiều theo cửa sổ trượt 60 giây để phát hiện bất thường thói quen (R11).
   - Kết hợp mô hình ngôn ngữ lớn cục bộ **Qwen 3.5 4B (qua Ollama)** với vòng lặp **Agent OODA Loop (Observe – Orient – Decide – Act)** và cơ chế **Tool Calling** để giải thích sự cố và tư vấn an ninh có căn cứ xác thực.
3. **Hiện thực hóa giao diện Desktop chuẩn EDR/DLP Doanh nghiệp:**
   - Xây dựng ứng dụng Desktop native bằng **PySide6** với chủ đề Dark Enterprise Cybersecurity (`#0B1220`, `#172337`, `#3B82F6`, `#22D3EE`).
   - Tích hợp 9 phân hệ chức năng: Dashboard tổng quan, Quét bảo vệ dữ liệu, Giám sát sự kiện thời gian thực, Ma trận luật rủi ro, Trợ lý AI Qwen, Trung tâm phê duyệt sự cố (Human-in-the-Loop), Vùng cách ly an toàn (Quarantine Vault), Báo cáo kiểm toán và Cài đặt hệ thống.
   - Hỗ trợ System Tray Icon, Windows Toast Notification và khởi động cùng Windows.
4. **Cam kết bảo mật dữ liệu tuyệt đối (Zero Raw PII Storage):**
   - Toàn bộ nhật ký và cơ sở dữ liệu SQLite chỉ lưu trữ số lượng và bản ghi đã được che giấu (Masking). Không lưu trữ bất kỳ chuỗi PII thô nào trên đĩa hoặc gửi qua mạng.

---

## 1.3. Đối tượng và phạm vi nghiên cứu

- **Đối tượng nghiên cứu:**
  - Hệ thống tệp, tiến trình, socket mạng và thiết bị lưu trữ di động trên hệ điều hành Windows.
  - Các kỹ thuật nhận diện biểu thức chính quy (Regex), thuật toán checksum (Luhn), độ hỗn loạn byte (Shannon Entropy).
  - Thuật toán học máy phát hiện dị biệt (Isolation Forest trong UEBA).
  - Kiến trúc tác tử AI tự trị (AI Agent), mô hình ngôn ngữ cục bộ (Local LLM), kỹ thuật Function/Tool Calling.
- **Phạm vi nghiên cứu:**
  - *Môi trường hệ điều hành:* Microsoft Windows 10 và Windows 11 (64-bit).
  - *Ngôn ngữ và nền tảng:* Python 3.11+, PySide6 (Qt for Python), SQLite WAL Mode, Ollama Runtime.
  - *Mô hình AI:* Qwen 3.5 4B / Qwen 2.5 7B chạy suy luận cục bộ (Local CPU/GPU).

---

## 1.4. Phương pháp nghiên cứu

1. **Phương pháp nghiên cứu lý thuyết:**
   - Nghiên cứu các tiêu chuẩn an ninh thông tin (ISO/IEC 27001, NIST SP 800-53).
   - Nghiên cứu khung ma trận tấn công điểm cuối **MITRE ATT&CK for Enterprise** (các kỹ thuật T1052, T1560, T1036, T1486, T1005, T1041).
   - Nghiên cứu cơ sở pháp lý về quyền riêng tư và dữ liệu cá nhân theo Nghị định 13/2023/NĐ-CP.
2. **Phương pháp thực nghiệm và kỹ thuật phần mềm:**
   - Áp dụng mô hình phát triển phần mềm lặp (Iterative Agile) theo kế hoạch 16 tuần.
   - Thiết lập môi trường kiểm thử tự động với 44 unit & integration test cases.
   - Xây dựng tập dữ liệu mô phỏng 30 kịch bản đối chứng (15 kịch bản tấn công/rủi ro cao và 15 kịch bản hành vi lành tính phức tạp) để đo lường các chỉ số khoa học: Precision, Recall, F1-Score, False Positive Rate (FPR) và Độ trễ (Latency).

---

## 1.5. Đóng góp của đề tài

1. **Đóng góp về mặt học thuật và kiến trúc:**
   - Đề xuất thành công mô hình phòng thủ 2 tầng **Hybrid 2-Tier Architecture**, giải quyết triệt để bài toán thắt nút cổ chai (Bottleneck) về độ trễ và hiện tượng ảo giác (Hallucination) của LLM khi giám sát điểm cuối.
   - Hiện thực hóa thành công vòng lặp **Agent Tool Calling OODA Loop** hoàn toàn offline trên máy tính cá nhân bằng mô hình Qwen, chứng minh tính khả thi của Edge AI/Local Agent trong an ninh mạng.
2. **Đóng góp về mặt ứng dụng thực tiễn:**
   - Cung cấp một phần mềm hoàn chỉnh, giao diện native mượt mà, sẵn sàng triển khai trên máy tính cá nhân hoặc máy trạm văn phòng mà không đòi hỏi hạ tầng máy chủ đắt tiền.
   - Đảm bảo cơ chế can thiệp an toàn có sự tham gia của con người (**Human-in-the-Loop**), triệt tiêu hoàn toàn rủi ro cách ly nhầm file công việc quan trọng của người dùng.
