# SỔ TAY HƯỚNG DẪN SỬ DỤNG (USER GUIDE)
## Sentinel DLP AI — Enterprise Data Defense v2.2

Chào mừng bạn đến với **Sentinel DLP AI**, giải pháp phòng thủ dữ liệu cá nhân và phát hiện hành vi rủi ro ứng dụng Trí tuệ Nhân tạo vận hành hoàn toàn cục bộ trên máy tính cá nhân (Endpoint DLP).

---

## 1. Yêu cầu Hệ thống & Chuẩn bị Môi trường

- **Hệ điều hành:** Microsoft Windows 10 hoặc Windows 11 (64-bit).
- **Python (nếu chạy từ mã nguồn):** Python 3.11+ (CI kiểm thử trên Python 3.13; tương thích Python 3.14, giao diện native PySide6).
- **Phần cứng khuyến nghị:**
  - CPU: 4 Cores trở lên (Intel Core i5 thế hệ 8 hoặc AMD Ryzen 5 trở lên).
  - RAM: Tối thiểu 8 GB (Khuyến nghị 16 GB nếu chạy song song Local LLM).
  - Dung lượng ổ cứng: Tối thiểu 5 GB trống (để lưu trữ Model Ollama và cơ sở dữ liệu nhật ký SQLite).
- **Phần mềm phụ trợ:**
  - [Ollama for Windows](https://ollama.com/download) (để chạy mô hình ngôn ngữ lớn cục bộ).
  - Mô hình đề xuất: `qwen3.5:4b` (hoặc `qwen2.5:1.5b` / `qwen3.5:2b` nếu GPU VRAM ≤ 2 GB để tối ưu tốc độ trả lời).

---

## 2. Hướng dẫn Khởi chạy Ứng dụng

### Cách 1: Sử dụng Bản đóng gói Thực thi Độc lập (Portable Executable)
Nếu bạn đã chạy công cụ đóng gói `build.bat`:
1. Mở thư mục `dist\SentinelDLP\`.
2. Nhấp đúp vào tệp tin **`SentinelDLP.exe`** để mở ứng dụng.
3. Ứng dụng sẽ hiển thị màn hình khởi động (**Splash Screen**) với nhận diện thương hiệu hình khiên an ninh trong ~0.5 giây trước khi vào giao diện chính.

### Cách 2: Khởi chạy từ Mã nguồn (Môi trường Lập trình viên)
1. Cài đặt thư viện: Nhấp đúp vào **`install.bat`** (hoặc chạy lệnh `pip install -r requirements.txt`).
2. Khởi động giao diện Desktop: Nhấp đúp vào **`run_app.bat`** (hoặc chạy lệnh `python run_app.py`).
3. Khởi động Agent ngầm (nếu chạy độc lập không qua GUI): Nhấp đúp vào **`run_agent.bat`**.

---

## 3. Khám phá 9 Phân hệ Chức năng Chính

Ứng dụng được thiết kế theo phong cách điều hành an ninh mạng chuyên nghiệp (**Dark Enterprise SOC**) với bảng màu Navy đậm `#0B1220`, thanh Sidebar `#111C2E` và màu nhấn Cyan `#22D3EE`.

### 3.1. Phân hệ 0: Tổng quan Hệ thống (SOC Dashboard)
Đây là màn hình trung tâm trả lời 4 câu hỏi cốt lõi của người dùng:
- **Khu vực A (4 Thẻ Chỉ số KPI):** 
  - *Trạng thái bảo vệ:* Có đèn xanh nhấp nháy (**Pulse Dot**) hiển thị trạng thái Agent trực tiếp.
  - *Cảnh báo trong ngày:* Đếm số lượng sự cố với hiệu ứng chuyển số mượt mà (**Counter Animation**).
  - *Tệp tin & sự kiện:* Tổng số thao tác tệp tin đang được giám sát thời gian thực.
  - *Cảnh báo nghiêm trọng:* Số sự cố mức High và Critical cần can thiệp.
- **Khu vực B (Phân tích Rủi ro - Threat Analytics):** Biểu đồ thanh tỷ lệ phân bổ các hành vi vi phạm (Lộ lọt PII, Thiết bị USB, Tiến trình lạ, Mã độc tống tiền, Lệch chuẩn UEBA).
- **Khu vực C (Sức khỏe Cảm biến - Protection Health):** Kiểm tra trực tiếp trạng thái của Watchdog (File), psutil (Process), Win32 (USB), Bộ nhận diện PII, Mô hình UEBA Isolation Forest và Dịch vụ Ollama AI.
- **Khu vực D (Nhật ký Sự cố Gần nhất):** Bảng 10 sự cố mới nhất kèm mức độ nguy hiểm và nút điều hướng nhanh.

### 3.2. Phân hệ 1: Bảo vệ Dữ liệu & Quét Nhạy cảm
- **Thêm thư mục bảo vệ & Thư mục loại trừ (`exclude_dirs`):** Nhấp nút `➕ Thêm thư mục bảo vệ` hoặc cấu hình thư mục loại trừ minh bạch (hiển thị trạng thái Watchdog từng thư mục).
- **Quét an ninh ngay:** Nhấp nút `🔍 Quét an ninh ngay` để quét tệp tin (`.txt`, `.csv`, `.json`, `.docx`, `.xlsx`, `.pdf`, `.zip`, ảnh OCR) tìm CCCD, thẻ ngân hàng, API Key/JWT, DB URI, địa chỉ VN, đo Shannon Entropy và phân loại rõ tệp lỗi/mã hóa/quá lớn.

### 3.3. Phân hệ 2: Giám sát Hệ thống, Cảm biến & Kiểm toán
- Hiển thị trạng thái thực tế của FileWatcher, ProcessMonitor, USBMonitor, số lượng sự kiện rơi (`dropped_events`), cảnh báo `AccessDenied` và giới hạn kỹ thuật User-Space.
- Gồm 2 tab: **Sự kiện cảm biến** và **Kiểm toán AI & HITL** (tra cứu mọi hành động từ `audit_logs`).

### 3.4. Phân hệ 3: Phát hiện Rủi ro & Học máy UEBA (AI Center)
Phân hệ trọng tâm thể hiện năng lực Machine Learning của đồ án:
- **Trạng thái Mô hình UEBA:** Hiển thị phiên bản đặc trưng (`v2.0` - 20 features Sin/Cos), số lượng mẫu baseline đã học, và tỷ lệ dự báo bất thường trên tập kiểm thử validation.
- **Đồng hồ đo Rủi ro (RiskScoreGauge):** Đồng hồ đo bán nguyệt hiển thị điểm rủi ro hành vi tổng hợp (0 - 100), chuyển màu từ Xanh lá (An toàn) sang Cam (Cảnh giác) và Đỏ (Nguy hiểm).
- **Quản lý Vòng đời Mô hình (Model Management):**
  - *Khởi tạo 1200 Mẫu Bootstrap:* Tạo tập hành vi mẫu ban đầu khi mới cài đặt ứng dụng.
  - *Huấn luyện từ Sự kiện Thật (DB):* Trích xuất các sự kiện hoạt động thực tế của người dùng từ cơ sở dữ liệu SQLite để mô hình học thói quen cá nhân.
  - *Kiểm định 100 Kịch bản:* Đánh giá tự động độ chính xác (Precision, Recall, F1-Score) và độ trễ suy luận trên 100 kịch bản kiểm thử (50 mẫu bình thường vs 50 mẫu tấn công/rò rỉ).
  - *Nạp lại Mô hình:* Cập nhật mô hình mới vào bộ nhớ mà không cần khởi động lại ứng dụng.
  - *Ghi chú:* Mọi thao tác huấn luyện đều chạy trên tiến trình nền bất đồng bộ (`UEBAWorker`), kèm thanh tiến trình trực quan và **không bao giờ làm đơ giao diện**.
- **Ma trận 11 Quy tắc An ninh (R01 - R11):** Bảng tra cứu chi tiết cơ chế phát hiện và số lần kích hoạt thực tế của từng luật.

### 3.5. Phân hệ 4: Trợ lý An ninh AI Cục bộ (Local Qwen + AI Harness)
- Giao diện trò chuyện Streaming trực tiếp với mô hình Ollama cục bộ (có nút **Dừng**, **Xóa chat**, hiển thị `Model`, `CPU/GPU offload`, `TTFT`, `tok/s`).
- Được bảo vệ bởi **AI Agent Harness 8 lớp**: chỉ dùng 7 công cụ chỉ đọc + tạo đề xuất `propose_response_action` đưa vào hàng đợi chờ duyệt HITL, tuyệt đối không tự ý xóa/cách ly tệp hay dừng tiến trình.

### 3.6. Phân hệ 5: Trung tâm Xử lý Sự cố (Human-in-the-Loop)
- **Hàng đợi Phê duyệt Can thiệp:** Hiển thị các hành động nguy hiểm cần người dùng duyệt (như cách ly tệp tin nghi ngờ hoặc kết thúc tiến trình lạ).
- **Phê duyệt:** Nhấp nút `Duyệt` $\rightarrow$ Hộp thoại xác nhận hiển thị $\rightarrow$ Hệ thống lập tức thực thi hành động, tự động tính toán mã băm SHA-256 bảo vệ toàn vẹn và thông báo kết quả bằng thanh **Toast Notification**.
- **Từ chối:** Nhấp nút `Từ chối` để hủy hành động và ghi nhận nhật ký kiểm toán.

### 3.7. Phân hệ 6: Vùng Cách ly An toàn (Quarantine Vault)
- Xem danh sách tất cả các tệp tin nguy hiểm đã bị cách ly vào Vault bí mật.
- Mỗi tệp tin hiển thị thời gian cách ly, đường dẫn ban đầu và mã băm SHA-256 xác thực.
- **Khôi phục tệp (Restore):** Nhấp `Khôi phục` để trả tệp về vị trí ban đầu. Hệ thống sẽ kiểm tra tính toàn vẹn SHA-256; nếu tệp bị sửa đổi hoặc nhiễm độc trong thời gian cách ly, hệ thống sẽ từ chối khôi phục để bảo vệ máy tính.

### 3.8. Phân hệ 7: Báo cáo & Đánh giá An ninh
- Tạo và xuất báo cáo an ninh định kỳ dưới định dạng Markdown hoặc HTML.
- Thống kê tỷ lệ vi phạm theo ngày, nhóm vi phạm phổ biến và danh sách các tệp tin rò rỉ nghiêm trọng nhất.

### 3.9. Phân hệ 8: Cài đặt & Thông số Vận hành
- Bật/tắt các cảm biến giám sát (Tệp tin, Tiến trình, USB).
- Điều chỉnh ngưỡng cảnh báo điểm rủi ro (Alert Threshold).
- Cấu hình địa chỉ dịch vụ Ollama (mặc định `http://localhost:11434`) và tên mô hình sử dụng.

---

## 4. Khay Hệ thống (System Tray) & Vận hành Ngầm

- Khi bạn bấm nút tắt `X` ở góc phải cửa sổ, ứng dụng **không bị tắt hoàn toàn** mà sẽ tự động thu nhỏ xuống khay hệ thống (System Tray Icon hình khiên an ninh) để duy trì khả năng phòng thủ liên tục.
- Nhấp đúp vào biểu tượng khay để khôi phục lại cửa sổ làm việc.
- Nhấp chuột phải vào biểu tượng khay để truy cập menu thao tác nhanh:
  - *Mở cửa sổ Sentinel DLP*
  - *Bật / Tắt bảo vệ thời gian thực*
  - *Quét an ninh nhanh*
  - *Thoát hoàn toàn ứng dụng*

---

## 5. Xử lý Sự cố Thường gặp (Troubleshooting)

1. **Badge hiển thị "Ollama Offline" hoặc "Mô hình chưa tải":**
   - Đảm bảo ứng dụng Ollama đã được mở trên Windows (có icon con lạc đà ở khay hệ thống).
   - Mở cửa sổ dòng lệnh (Terminal/Command Prompt) và chạy lệnh: `ollama run qwen3.5:4b`.
2. **Không nhận diện được thiết bị USB:**
   - Đảm bảo thiết bị USB được định dạng hệ thống tệp chuẩn của Windows (FAT32, exFAT hoặc NTFS) và được gán ký tự ổ đĩa (ví dụ `E:\`, `F:\`).
3. **Ứng dụng cảnh báo không đủ quyền:**
   - Để kết thúc các tiến trình hệ thống đáng ngờ hoặc truy cập một số thư mục hệ thống đặc quyền, hãy nhấp chuột phải vào ứng dụng và chọn **Run as administrator** (Chạy với quyền Quản trị viên).
