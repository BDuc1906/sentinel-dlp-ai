# CHÍNH SÁCH BẢO VỆ DỮ LIỆU & QUYỀN RIÊNG TƯ (PRIVACY POLICY)
## Sentinel DLP AI — Enterprise Data Defense v2.0

> **Cam kết cốt lõi:** Dữ liệu người dùng là bất khả xâm phạm. Sentinel DLP AI tuân thủ nghiêm ngặt nguyên tắc **Zero Raw PII Storage** và **100% On-Device Processing**. Không có bất kỳ dữ liệu cá nhân thô nào được gửi ra ngoài máy tính hoặc lưu trữ không mã hóa trong cơ sở dữ liệu.

---

## 1. Nguyên tắc Xử lý Dữ liệu (Guiding Principles)

1. **Xử lý Cục bộ Hoàn toàn (100% On-Device / Local Processing):**
   - Mọi quy trình quét nội dung tệp, trích xuất dữ liệu, phát hiện thực thể nhạy cảm (PII/Secret), phân tích học máy (UEBA Isolation Forest) và suy luận mô hình ngôn ngữ lớn (Local LLM Qwen qua Ollama) đều diễn ra cục bộ trong bộ nhớ RAM của máy tính người dùng.
   - Ứng dụng không sử dụng bất kỳ Cloud API thương mại nào (như OpenAI, Anthropic hay Google Cloud) để phân tích nội dung, đảm bảo không phụ thuộc vào kết nối Internet và loại bỏ hoàn toàn nguy cơ rò rỉ dữ liệu qua đường truyền mạng.

2. **Không lưu trữ nội dung thô (Zero Raw PII Storage):**
   - Khi cảm biến phát hiện dữ liệu nhạy cảm (như Số định danh CCCD, Số thẻ tín dụng, Số tài khoản ngân hàng, Mật khẩu, API Token...), hệ thống **tuyệt đối không bao giờ** lưu nguyên văn chuỗi ký tự đó vào cơ sở dữ liệu SQLite hay tệp nhật ký.
   - Dữ liệu trước khi ghi nhận vào bảng `events` hoặc `alerts` bắt buộc phải trải qua cơ chế che giấu (Masking):
     - Ví dụ CCCD `001201012345` $\rightarrow$ lưu dạng `***2345` hoặc mã hash `SHA-256(CCCD + Salt)`.
     - Số thẻ tín dụng `4532...1890` $\rightarrow$ chỉ lưu 4 số cuối `****-****-****-1890` kèm tổng số lượng phát hiện.

3. **Mã hóa và Kiểm tra Tính Toàn vẹn (Cryptographic Integrity):**
   - Các tệp tin vi phạm chính sách bị người dùng đưa vào **Vùng cách ly (Quarantine Vault)** đều được tính toán mã băm mật mã SHA-256 theo từng khối dữ liệu (Chunked 64KB).
   - Tên tệp trong Vault được gán định danh ngẫu nhiên UUID4 kèm siêu dữ liệu `.meta.json`.
   - Trước khi người dùng phục hồi (Restore) tệp từ Vault về vị trí cũ, hệ thống tiến hành băm lại SHA-256 đối chiếu với bản ghi gốc; nếu phát hiện sai khác (nghi ngờ bị mã độc chỉnh sửa hoặc can thiệp bất hợp pháp), hệ thống sẽ lập tức từ chối khôi phục để bảo vệ an toàn cho hệ điều hành.

4. **Quyền Kiểm soát Thuộc về Người dùng (Human-in-the-Loop):**
   - Mọi hành động mang tính can thiệp mạnh đến hệ thống (như cách ly tệp tin, di chuyển tệp, chấm dứt tiến trình ứng dụng `kill process`) bắt buộc phải thông qua sự phê duyệt của người dùng tại giao diện **Trung tâm xử lý sự cố (Incident Center)**.
   - Hệ thống tự động chỉ thực hiện các hành động phòng ngừa thụ động (ghi nhật ký kiểm toán, phát cảnh báo trên màn hình Desktop).

---

## 2. Danh mục Dữ liệu được Thu thập & Giám sát

| Loại dữ liệu | Mục đích giám sát | Hình thức lưu trữ |
|---|---|---|
| **Đường dẫn tệp tin (File Path)** | Theo dõi biến động tạo, sửa, xóa, đổi đuôi | Chuỗi ký tự đường dẫn cục bộ |
| **Loại tệp & Đuôi mở rộng (Extension)** | Phát hiện hành vi đổi đuôi che giấu, mã hóa Ransomware | Đuôi chuẩn hóa (`.docx`, `.xlsx`, `.pdf`...) |
| **Độ hỗn loạn Shannon Entropy** | Đo lường độ ngẫu nhiên nhằm phát hiện tệp nén hoặc tệp bị mã hóa độc hại | Số thực (`float` từ 0.0 đến 8.0) |
| **Thực thể PII & Bí mật bảo mật** | Đánh giá mức độ nhạy cảm của tệp tin | Số lượng phát hiện (`count`) & chuỗi che giấu (`***678`) |
| **Định danh tiến trình (PID & Process Name)** | Xác định ứng dụng đang đọc/ghi tệp hoặc kết nối mạng | Tên tệp thực thi (`notepad.exe`, `python.exe`) & PID |
| **Vector đặc trưng UEBA** | Học máy nhận diện hành vi bất thường của người dùng | 20 chỉ số số học (chu kỳ giờ Sin/Cos, vận tốc tệp, entropy) |

---

## 3. Quản lý Quyền Riêng tư trên Giao diện Desktop

Người dùng có toàn quyền cấu hình và kiểm soát dữ liệu của mình thông qua 9 phân hệ của ứng dụng Sentinel DLP AI:
1. **Tùy chỉnh Thư mục Bảo vệ:** Người dùng tự chỉ định thư mục cần giám sát (ví dụ `D:\TaiLieuQuanTrong`, `C:\Users\...\Documents`) tại trang *Bảo vệ dữ liệu*. Các thư mục ngoài phạm vi chỉ định sẽ không bị theo dõi.
2. **Xóa Lịch sử & Huấn luyện lại:** Người dùng có thể xóa nhật ký sự cố hoặc yêu cầu huấn luyện lại mô hình học máy UEBA bất kỳ lúc nào tại trang *Phát hiện rủi ro & Học máy UEBA*.
3. **Quản trị Khóa Vault:** Tệp tin trong Vault chỉ có thể truy cập bởi người dùng có quyền Administrator trên máy tính Windows đó.

---

## 4. Tuân thủ Pháp lý & Quy chuẩn

Sentinel DLP AI được thiết kế tuân thủ các quy định hiện hành về an toàn thông tin mạng và bảo vệ dữ liệu cá nhân:
- **Nghị định 13/2023/NĐ-CP của Chính phủ Việt Nam** về bảo vệ dữ liệu cá nhân.
- **Tiêu chuẩn ISO/IEC 27001:2022** về hệ thống quản lý an toàn thông tin (ISMS).
- **Nguyên tắc Privacy-by-Design** của Liên minh Châu Âu (GDPR).

Mọi thắc mắc hoặc báo cáo lỗ hổng an ninh xin gửi về:
- **Tác giả:** Bùi Anh Đức (BDuc1906)
- **Email:** duc1962005@gmail.com
