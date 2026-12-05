# CHƯƠNG 6: KẾT LUẬN VÀ HƯỚNG PHÁT TRIỂN

## 6.1. Tổng kết các kết quả đạt được của đề tài

Sau 16 tuần nghiên cứu, thiết kế kiến trúc và hiện thực hóa sản phẩm theo mục tiêu đề ra, đề tài **"Xây dựng Local AI Security Agent bảo vệ dữ liệu cá nhân và phát hiện hành vi rủi ro trên máy trạm Windows"** đã hoàn thành trọn vẹn và đạt được các kết quả nổi bật sau:

### 1. Hiện thực hóa thành công Hệ thống Bảo vệ Dữ liệu Cục bộ (Sentinel DLP)
- **Cơ chế giám sát đa cảm biến (Multi-Sensor Subsystem):** Tích hợp cảm biến tệp tin thời gian thực (`watchdog`), giám sát tiến trình hệ điều hành (`psutil`), bắt sự kiện gắn kết thiết bị ngoại vi USB (`win32 GetDriveTypeW`), và trích xuất chữ viết trong tệp tin hình ảnh qua Windows Runtime OCR (`scripts/ocr_win.ps1`). Cảm biến Clipboard được quy hoạch trong lộ trình nâng cấp tiếp theo.
- **Bộ nhận diện dữ liệu nhạy cảm chuyên sâu (PII & Secret Engine):** Nhận diện chính xác 12 loại dữ liệu nhạy cảm theo bối cảnh Việt Nam (CCCD, CMND, Số điện thoại, Mã số thuế, Thẻ thanh toán quốc tế, Địa chỉ VN) và bí mật lập trình (API Keys/JWT/Stripe, Database Connection Strings, Private Keys) với xử lý an toàn định dạng cấu trúc (CSV, JSON) và tệp lỗi/quá lớn.
- **Nguyên tắc cốt lõi Zero Raw PII Content Storage:** Nội dung tệp tin phân tích và các giá trị PII nhạy cảm đều được che giấu (`mask()`) và kiểm tra lại ở `ContextManager` + `OutputValidator` trước khi ghi vào cơ sở dữ liệu SQLite WAL v3 (`audit_logs`, `events`, `alerts`) hoặc đưa tới LLM.

### 2. Phát triển thành công Động cơ Phân tích Rủi ro 3 Tầng (Hybrid 3-Tier + Sequence Correlator)
- **Tầng 1 (Deterministic Rule Engine):** Bộ luật ngữ cảnh R01–R11 ánh xạ trực tiếp theo ma trận MITRE ATT&CK với `Deterministic Rule Supremacy`.
- **Tầng 2 (Unsupervised Anomaly Detection - UEBA):** Thuật toán Isolation Forest trên 20 đặc trưng hành vi (`ueba_features.py`) kèm hiệu chuẩn bách phân vị thực nghiệm.
- **Tầng 3 (Hybrid Fusion & Sequence Correlator):** Tương quan chuỗi hành vi nhiều bước (`agent/correlator.py`: C01–C04 trong cửa sổ 300s), tính `confidence`, phân loại 4 mức rủi ro (`low`, `medium`, `high`, `critical`) và giải thích nguyên nhân cụ thể; chứng minh vượt trội rõ rệt so với chỉ dùng Luật hoặc chỉ dùng UEBA trong `eval/benchmark_hybrid.py`.

### 3. Tích hợp Trợ lý AI với AI Agent Harness 8 lớp & Ollama Streaming
- Triển khai mô hình ngôn ngữ lớn cục bộ `qwen3.5:4b` qua Ollama Streaming (`stream=True`, `think=False`, `keep_alive=10m`, nút Dừng giữa chừng và theo dõi CPU/GPU offload qua `/api/ps`).
- Bao bọc toàn bộ AI Agent bởi **AI Agent Harness 8 thành phần** (`ai/harness/`) và **8 công cụ an toàn** (7 công cụ chỉ đọc + `propose_response_action` tạo đề xuất `pending` HITL); chặn đứng Prompt Injection, công cụ ngoài allowlist, tác động tới tiến trình hệ thống/Sentinel hoặc dữ liệu DB/Vault nội bộ.
- Thực thi nghiêm ngặt nguyên tắc **Human-in-the-Loop**: Mọi hành động can thiệp (`quarantine` với kiểm tra SHA-256 hai chiều & atomic rollback, `block_process`) phải được người dùng phê duyệt tại giao diện và ghi nhận đầy đủ vào `audit_logs`.

### 4. Xây dựng Ứng dụng Desktop Dark SOC, CI/CD & Đóng gói
- Giao diện người dùng **PySide6 (Qt6)** với 9 phân hệ (bao gồm `SystemMonitorPage` tích hợp trạng thái từng cảm biến + tab `Kiểm toán AI & HITL`, quản lý `exclude_dirs`, kiểm tra cập nhật hỗ trợ SHA-256 + Authenticode + rollback PowerShell).
- Thiết lập quy trình CI/CD tự động (`.github/workflows/ci.yml`), tài liệu Threat Model (`docs/THREAT_MODEL.md`), giới hạn cảm biến (`docs/SENSOR_LIMITATIONS.md`) và cấu hình đóng gói kép PyInstaller (`SentinelDLP.exe` + `SentinelAgent.exe`).

---

## 6.2. Đóng góp khoa học và giá trị thực tiễn

### 1. Đóng góp về mặt học thuật và khoa học
- **Mô hình kết hợp Rule-Engine và Học máy không giám sát:** Giải quyết triệt để điểm yếu của các hệ thống DLP truyền thống (dễ bị qua mặt bởi các biến thể hành vi mới) và hệ thống thuần AI (độ trễ cao, tỷ lệ báo động giả lớn).
- **Quy trình bảo tồn quyền riêng tư đa lớp (Privacy-Preserving Pipeline):** Đưa ra phương pháp luận thực tiễn về việc vừa phát hiện rò rỉ dữ liệu vừa tuân thủ các quy định bảo vệ dữ liệu cá nhân (Nghị định 13/2023/NĐ-CP của Chính phủ Việt Nam).
- **Ứng dụng Local LLM có kiểm soát trong an ninh phòng thủ:** Chứng minh tính khả thi của việc sử dụng các mô hình ngôn ngữ nhỏ (Small Language Models - SLM) để giải thích sự cố an ninh và khuyến nghị phản ứng sự cố theo thời gian thực ngay trên thiết bị biên.

### 2. Giá trị thực tiễn đối với xã hội và doanh nghiệp
- Cung cấp một giải pháp phần mềm phòng chống thất thoát dữ liệu mã nguồn mở, độc lập, chi phí thấp (Zero Cost Software License) phục vụ giám sát và hỗ trợ ứng phó sự cố rủi ro trên máy tính cá nhân.
- Phù hợp triển khai cho người dùng cá nhân (freelancer, lập trình viên, kế toán, nhà quản lý) có nhu cầu bảo vệ tài liệu tài chính, bí mật công nghệ và thông tin nhân thân.
- Khả năng thích ứng cao cho các doanh nghiệp vừa và nhỏ (SMEs) chưa đủ ngân sách trang bị các giải pháp bảo mật đắt đỏ hàng chục nghìn USD.

---

## 6.3. Những điểm hạn chế của đề tài

Để đảm bảo tính trung thực khoa học, tác giả làm rõ các giới hạn kỹ thuật của phiên bản hiện tại:

1. **Phạm vi giám sát mức User-Space (Hệ thống giám sát và phản ứng, không phải Inline Blocker):**
   - Hệ thống hoạt động ở tầng người dùng (User-Mode) qua `watchdog`, `psutil` và Win32 API. Các sự kiện ghi tệp hoặc cắm USB được phát hiện và cảnh báo ngay sau khi diễn ra; đây không phải là cơ chế chặn I/O tầng thấp trước khi thao tác bắt đầu (Pre-I/O Kernel Blocking).
2. **Khả năng xử lý tệp PDF dạng ảnh quét thuần túy:**
   - Hiện tại bộ trích xuất hỗ trợ PDF có lớp chữ (Text layer) và OCR cho các tệp hình ảnh rời (`.png`, `.jpg`). Các tệp PDF scan thuần ảnh (không có text stream) hiện chưa được chuyển đổi raster để OCR tự động.
3. **Mô hình UEBA cần thời gian tích lũy hành vi thực tế:**
   - Trong giai đoạn đầu khởi tạo, UEBA sử dụng dữ liệu nền mô phỏng văn phòng (Bootstrap Baseline). Mô hình cần thời gian người dùng vận hành thực tế kết hợp chạy công cụ cập nhật baseline để phản ánh chính xác thói quen cá nhân.
4. **Giới hạn về phân tích mạng và bộ nhớ tạm Clipboard:**
   - Chưa tích hợp cảm biến theo dõi Clipboard và chưa phân tích nội dung gói tin HTTPS bị mã hóa TLS ở tầng mạng.

---

## 6.4. Hướng phát triển và mở rộng trong tương lai

Dựa trên các nền tảng vững chắc đã xây dựng, tác giả định hướng phát triển hệ thống trong các giai đoạn tiếp theo như sau:

1. **Nâng cấp tầng cảm biến xuống Kernel Driver (Windows File System Minifilter Driver):**
   - Chuyển đổi mô-đun giám sát tệp tin sang kiến trúc Windows Minifilter Driver (`fltmgr.sys`). Điều này cho phép hệ thống chặn đứng (Block I/O) hành vi ghi/đọc tệp nhạy cảm **ngay trước khi tệp được mở hoặc mã hóa**.
2. **Bổ sung cảm biến Clipboard và giải mã tài liệu quét sâu:**
   - Tích hợp cảm biến Clipboard thời gian thực với Windows Win32 API và bộ giải mã đa trang cho tài liệu PDF quét thuần ảnh.
3. **Mở rộng kiến trúc Quản trị Tập trung (Enterprise Centralized Management Dashboard):**
   - Phát triển giao diện máy chủ trung tâm (Server SOC/SIEM) hỗ trợ đồng bộ các cảnh báo rủi ro qua giao thức gRPC/mTLS an toàn giữa nhiều máy trạm trong mạng nội bộ.
4. **Hỗ trợ đa nền tảng (Cross-Platform Support):**
   - Mở rộng các mô-đun cảm biến sang hệ điều hành Linux (sử dụng `eBPF` và `inotify`) và macOS (sử dụng `Endpoint Security Framework - ESF`).

---

## 6.5. Lời kết

Đề tài tốt nghiệp không chỉ mang lại kết quả là một phần mềm hoạt động ổn định, chính xác và có tính ứng dụng cao, mà còn cung cấp một bức tranh toàn diện về xu hướng kết hợp giữa an toàn thông tin truyền thống và trí tuệ nhân tạo hiện đại. Trong bối cảnh các hiểm họa an ninh mạng và rò rỉ dữ liệu cá nhân ngày càng diễn biến phức tạp, tác giả tin tưởng rằng kiến trúc **Local AI Security Agent** với triết lý **Deterministic Rule Supremacy**, **Zero Raw PII Content Storage** và **Human-in-the-Loop** sẽ là một hướng đi triển vọng, góp phần nâng cao năng lực bảo vệ dữ liệu cho người dùng và cộng đồng công nghệ thông tin tại Việt Nam.
