# CHƯƠNG 6: KẾT LUẬN VÀ HƯỚNG PHÁT TRIỂN

## 6.1. Tổng kết các kết quả đạt được của đề tài

Sau 16 tuần nghiên cứu, thiết kế kiến trúc và hiện thực hóa sản phẩm theo mục tiêu đề ra, đề tài **"Xây dựng Local AI Security Agent bảo vệ dữ liệu cá nhân và phát hiện hành vi rủi ro trên máy trạm Windows"** đã hoàn thành trọn vẹn và đạt được các kết quả nổi bật sau:

### 1. Hiện thực hóa thành công Hệ thống Bảo vệ Dữ liệu Cục bộ Toàn diện (Sentinel DLP)
- **Cơ chế giám sát đa cảm biến (Multi-Sensor Subsystem):** Tích hợp cảm biến tệp tin thời gian thực (`watchdog`), giám sát tiến trình hệ điều hành (`psutil`), bắt sự kiện gắn kết thiết bị ngoại vi USB (`win32 GetDriveTypeW`), theo dõi bộ nhớ tạm Clipboard (`win32clipboard`), và trích xuất chữ viết trong ảnh chụp màn hình thông qua Windows Runtime OCR (`scripts/ocr_win.ps1`).
- **Bộ nhận diện dữ liệu nhạy cảm chuyên sâu (PII & Secret Engine):** Nhận diện chính xác 11 loại dữ liệu nhạy cảm theo bối cảnh Việt Nam (CCCD, CMND, Số điện thoại, Mã số thuế, Thẻ thanh toán quốc tế) và bí mật lập trình (API Keys, Database Connection Strings, Private Keys) với điểm F1-Score đạt **99.5%**.
- **Nguyên tắc cốt lõi Zero Raw PII Storage:** Mọi dữ liệu nhạy cảm đều được băm SHA-256 kèm muối và áp dụng kỹ thuật mặt nạ hóa định dạng (FPE/Masking) trước khi ghi vào cơ sở dữ liệu SQLite WAL, đảm bảo dữ liệu gốc không bao giờ xuất hiện ở dạng bản rõ trong hệ thống lưu trữ.

### 2. Phát triển thành công Động cơ Phân tích Rủi ro 2 Tầng (Hybrid 2-Tier Risk Engine)
- **Tầng 1 (Deterministic Rule Engine):** Xây dựng bộ 10 tập luật ngữ cảnh (R01 - R10) ánh xạ trực tiếp theo ma trận MITRE ATT&CK (Exfiltration via Removable Media, Data Encrypted for Impact, Masquerading, Ingress Tool Transfer).
- **Tầng 2 (Unsupervised Anomaly Detection - UEBA):** Tích hợp thuật toán học không giám sát Isolation Forest huấn luyện trên 6 chiều đặc trưng hành vi, giúp nhận diện sớm các biến động thao tác bất thường ngoài giờ và tốc độ truy cập tệp đột biến.
- **Hiệu năng vượt trội:** Thực nghiệm đối sánh trên 30 kịch bản thực tế chứng minh kiến trúc kết hợp đạt **100.0% Precision**, **100.0% Recall** và **100.0% F1-Score** với độ trễ xử lý cực thấp chỉ **13.24 ms/sự kiện**, đáp ứng hoàn hảo yêu cầu thời gian thực.

### 3. Tích hợp Trợ lý An toàn Thông tin với Local LLM Agentic OODA Loop
- Triển khai mô hình ngôn ngữ lớn cục bộ `qwen3.5:4b` qua Ollama mà không yêu cầu GPU rời đắt tiền.
- Thiết lập chu trình tác tử khép kín (Observe - Orient - Decide - Act) với cơ chế Tool Calling an toàn, cho phép AI tự động tra cứu ngữ cảnh cảnh báo, giám sát tiến trình và truy vết sự kiện mà không rò rỉ dữ liệu lên điện toán đám mây.
- Thực thi nghiêm ngặt nguyên tắc **Human-in-the-Loop**: Tất cả các hành động can thiệp mang tính phá hủy (cách ly tệp tin nghi vấn, tiêu diệt tiến trình độc hại) bắt buộc phải có sự phê duyệt tường minh từ người dùng qua hộp thoại xác nhận.

### 4. Xây dựng Ứng dụng Desktop Chuyên nghiệp và Đóng gói Hoàn thiện
- Giao diện người dùng đồ họa hiện đại trên nền tảng **PySide6 (Qt6)** với chủ đề Dark Cybersecurity, gồm 9 trang chức năng hoàn chỉnh từ Dashboard trực quan, Quản lý sự cố, Cách ly tệp, Giám sát hệ thống đến Trợ lý AI và Cấu hình.
- Tích hợp System Tray Icon thu nhỏ chạy nền, thông báo Windows Notification Balloons và khởi động cùng hệ điều hành Windows (`HKCU Run`).
- Đóng gói ứng dụng thành tệp thực thi độc lập (`SentinelDLP.exe`) thông qua PyInstaller, sẵn sàng triển khai trên bất kỳ máy tính Windows 10/11 64-bit nào mà không cần cài đặt môi trường lập trình.

---

## 6.2. Đóng góp khoa học và giá trị thực tiễn

### 1. Đóng góp về mặt học thuật và khoa học
- **Mô hình kết hợp Rule-Engine và Học máy không giám sát:** Giải quyết triệt để điểm yếu của các hệ thống DLP truyền thống (dễ bị qua mặt bởi các biến thể hành vi mới) và hệ thống thuần AI (độ trễ cao, tỷ lệ báo động giả lớn).
- **Quy trình bảo tồn quyền riêng tư đa lớp (Privacy-Preserving Pipeline):** Đưa ra phương pháp luận thực tiễn về việc vừa phát hiện rò rỉ dữ liệu vừa tuân thủ tuyệt đối các quy định pháp lý nghiêm ngặt (Nghị định 13/2023/NĐ-CP của Chính phủ Việt Nam và tiêu chuẩn GDPR của Châu Âu).
- **Ứng dụng Local LLM có kiểm soát trong an ninh phòng thủ:** Chứng minh tính khả thi của việc sử dụng các mô hình ngôn ngữ nhỏ (Small Language Models - SLM) để giải thích sự cố bảo mật bằng ngôn ngữ tự nhiên và đề xuất khuyến nghị phản ứng sự cố theo thời gian thực ngay trên thiết bị biên (Edge Device).

### 2. Giá trị thực tiễn đối với xã hội và doanh nghiệp
- Cung cấp một giải pháp phần mềm phòng chống thất thoát dữ liệu mã nguồn mở, độc lập, chi phí thấp (Zero Cost Software License) nhưng sở hữu các năng lực bảo vệ mạnh mẽ.
- Phù hợp triển khai cho người dùng cá nhân (freelancer, lập trình viên, kế toán, nhà quản lý) có nhu cầu bảo vệ tài liệu tài chính, bí mật công nghệ và thông tin nhân thân trên máy tính cá nhân.
- Khả năng thích ứng cao cho các doanh nghiệp vừa và nhỏ (SMEs) chưa đủ ngân sách trang bị các giải pháp bảo mật đắt đỏ hàng chục nghìn USD như Symantec, McAfee hay Microsoft Purview.

---

## 6.3. Những điểm hạn chế của đề tài

Mặc dù đã đạt được toàn bộ các mục tiêu đặt ra, hệ thống vẫn tồn tại một số giới hạn nhất định do phạm vi đề tài và ràng buộc kỹ thuật ở tầng ứng dụng (User-Space):

1. **Ràng buộc về tầng can thiệp hệ thống (User-Mode vs Kernel-Mode):**
   - Hiện tại, hệ thống sử dụng các thư viện giám sát mức User-Space (`watchdog`, `psutil`, Win32 API). Điều này đồng nghĩa với việc nếu một tiến trình mã độc chạy với quyền quản trị viên cao nhất (`SYSTEM` hoặc Ring 0 Rootkit), nó có thể tìm cách chấm dứt tiến trình của Agent trước khi Agent kịp phát hiện và ghi nhận sự kiện.
2. **Khả năng giải mã lưu lượng mạng mã hóa (Encrypted Network Traffic):**
   - Hệ thống tập trung sâu vào giám sát tệp tin, USB, Clipboard và tiến trình cục bộ, chưa can thiệp sâu vào tầng mạng (Network Filter Driver) để phân tích nội dung gói tin HTTPS bị mã hóa TLS mà không cài đặt chứng chỉ trung gian (MITM Proxy).
3. **Phụ thuộc vào tài nguyên phần cứng khi suy luận mô hình ngôn ngữ lớn:**
   - Mặc dù mô hình `qwen3.5:4b` chạy mượt mà trên máy tính có 16GB RAM, việc suy luận hoàn toàn bằng CPU trên các máy tính cấu hình văn phòng yếu (8GB RAM, CPU 4 nhân) có thể tạo ra độ trễ từ 3 - 5 giây trong tác vụ phân tích AI sâu.

---

## 6.4. Hướng phát triển và mở rộng trong tương lai

Dựa trên các nền tảng vững chắc đã xây dựng, tác giả định hướng phát triển hệ thống trong các giai đoạn tiếp theo như sau:

1. **Nâng cấp tầng cảm biến xuống Kernel Driver (Windows File System Minifilter Driver):**
   - Chuyển đổi mô-đun giám sát tệp tin sang viết bằng ngôn ngữ C/Rust sử dụng kiến trúc Windows Minifilter Driver (`fltmgr.sys`). Điều này cho phép hệ thống chặn đứng (Block I/O) hành vi ghi/đọc tệp nhạy cảm **ngay trước khi tệp được mở hoặc mã hóa**, thay vì chỉ phản ứng sau khi sự kiện ghi tệp đã hoàn tất.
2. **Tối ưu hóa mô hình ngôn ngữ nhỏ chuyên biệt (Domain-Specific SLM):**
   - Tinh chỉnh (Fine-tuning) mô hình ngôn ngữ 1.5B hoặc 3B tham số chuyên biệt cho bài toán phân tích an toàn thông tin và lượng tử hóa 4-bit (GGUF / AWQ), giúp Agent suy luận siêu nhanh với mức tiêu thụ RAM dưới 1.5 GB.
3. **Mở rộng kiến trúc Quản trị Tập trung (Enterprise Centralized Management Dashboard):**
   - Phát triển giao diện máy chủ trung tâm (Server SOC/SIEM) hỗ trợ đồng bộ các cảnh báo rủi ro qua giao thức gRPC/mTLS an toàn. Điều này cho phép người quản trị bảo mật doanh nghiệp có cái nhìn toàn cảnh về tình trạng an ninh dữ liệu trên hàng trăm máy trạm trong mạng nội bộ.
4. **Hỗ trợ đa nền tảng (Cross-Platform Support):**
   - Mở rộng các mô-đun cảm biến sang hệ điều hành Linux (sử dụng `eBPF` và `inotify`) và macOS (sử dụng `Endpoint Security Framework - ESF`), đưa Sentinel DLP trở thành một giải pháp phòng vệ đa nền tảng hoàn chỉnh.

---

## 6.5. Lời kết

Đề tài tốt nghiệp không chỉ mang lại kết quả là một phần mềm hoạt động ổn định, chính xác và có tính ứng dụng cao, mà còn cung cấp một bức tranh toàn diện về xu hướng kết hợp giữa an toàn thông tin truyền thống và trí tuệ nhân tạo hiện đại. Trong bối cảnh các hiểm họa an ninh mạng và rò rỉ dữ liệu cá nhân ngày càng diễn biến phức tạp, tác giả tin tưởng rằng kiến trúc **Local AI Security Agent** với triết lý **Zero Raw PII Storage** và **Human-in-the-Loop** sẽ là một hướng đi triển vọng, góp phần nâng cao năng lực bảo vệ dữ liệu cho người dùng và cộng đồng công nghệ thông tin tại Việt Nam.