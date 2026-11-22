# CHƯƠNG 4: HIỆN THỰC HÓA VÀ TRIỂN KHAI HỆ THỐNG

## 4.1. Kiến trúc phân tầng mã nguồn

Hệ thống được tổ chức theo kiến trúc phân tách nghiêm ngặt giữa **Lõi bảo mật (Security Agent Core)**, **Tầng dịch vụ (Service Layer)** và **Giao diện người dùng (PySide6 Desktop UI)**:

```text
D:\dlp-agent\dlp-agent\
├── agent/                       # LÕI GIÁM SÁT AN NINH (DAEMON BACKEND)
│   ├── sensors/                 # Cảm biến hệ thống (Watchdog, psutil, USB Win32)
│   ├── agent.py                 # Bộ điều phối vòng đời và hàng đợi sự kiện (Queue)
│   ├── detectors.py             # Động cơ nhận diện 11 loại PII & Khóa bảo mật
│   ├── file_extractor.py        # Trích xuất văn bản đa định dạng, Shannon Entropy & OCR
│   ├── pipeline.py              # Làm giàu sự kiện (Enrichment Pipeline)
│   ├── risk_engine.py           # Ma trận luật chấm điểm rủi ro R01-R11
│   ├── ueba.py                  # Mô hình học máy Isolation Forest
│   └── actions.py               # Module cách ly tệp an toàn và xử lý tiến trình
│
├── app/                         # GIAO DIỆN DESKTOP ENTERPRISE (PYSIDE6)
│   ├── main.py                  # Điểm khởi chạy chính của ứng dụng Desktop
│   ├── theme/                   # Bảng màu Dark Cybersecurity (#0B1220) & dark.qss
│   ├── services/                # Dịch vụ SQLite WAL, Cấu hình, Thông báo Windows & Agent Tools
│   ├── controllers/             # Điều khiển tiến trình ngầm và kiểm tra trạng thái Ollama
│   ├── workers/                 # Luồng nền QThread (ScanWorker, AIWorker) chống đơ giao diện
│   └── ui/                      # Giao diện Sidebar, TitleBar, Dialogs và 9 trang chức năng
│
├── run_app.py                   # Script khởi chạy ứng dụng chính
├── run_app.bat                  # Thực thi nhanh 1-click cho người dùng Windows
└── build.bat / dlp_agent.spec   # Cấu hình đóng gói PyInstaller thành file .exe độc lập
```

---

## 4.2. Hiện thực hóa các cảm biến điểm cuối (Windows Endpoint Sensors)

### 4.2.1. Cảm biến hệ thống tệp (Watchdog File System Sensor)
Sử dụng thư viện `watchdog` kết nối với API `ReadDirectoryChangesW` của Windows để lắng nghe thời gian thực toàn bộ biến động trong các thư mục được bảo vệ:
- Bắt các sự kiện: `FileCreatedEvent`, `FileModifiedEvent`, `FileMovedEvent`, `FileDeletedEvent`.
- **Cơ chế Debounce & Settle Time:** Khi một file lớn đang được ghi hoặc tải dở, hệ thống trì hoãn một khoảng thời gian ngắn `settle_sec = 1.0s` để file ghi xong hoàn toàn trước khi mở luồng đọc dữ liệu, tránh xung đột khóa tệp (`WinError 32`).

### 4.2.2. Cảm biến thiết bị lưu trữ ngoại vi USB (Win32 USB Monitor)
Tích hợp trực tiếp với API `GetDriveTypeW` từ thư viện `kernel32.dll` thông qua `ctypes`:
- Quét các phân vùng đĩa được kết nối trên Windows.
- Nhận diện chính xác mã loại ổ đĩa: `DRIVE_REMOVABLE = 2`.
- Phát hiện tức thời sự kiện cắm nóng (Plug) hoặc rút thiết bị (Unplug), đồng thời tự động bổ sung ký tự ổ đĩa USB vào phạm vi giám sát của Watchdog.

### 4.2.3. Cảm biến tiến trình và socket mạng (Process & Network Monitor)
Sử dụng `psutil` để quét chu kỳ định kỳ (`process_poll_sec = 10s`):
- Trích xuất danh sách các tệp đang mở (`open_files`) và lọc các tệp nằm trong thư mục bảo vệ.
- Trích xuất danh sách các kết nối socket mạng đang thiết lập (`net_connections`) với trạng thái `ESTABLISHED`.
- Lọc bỏ các địa chỉ IP nội bộ, loopback và link-local bằng module chuẩn `ipaddress`, chỉ cảnh báo khi tiến trình có kết nối ra các địa chỉ IP Public trên Internet.
- **Xử lý quyền hạn:** Bao bọc xử lý ngoại lệ `psutil.AccessDenied` và `psutil.NoSuchProcess` để đảm bảo hệ thống chạy mượt mà ngay cả khi người dùng không có quyền quản trị viên cao nhất (Non-Administrator).

---

## 4.3. Quản lý lưu trữ SQLite với cơ chế WAL và Thread Safety

Để phục vụ mô hình đa tiến trình (Agent chạy nền ghi log và Desktop UI đọc/truy vấn đồng thời), hệ thống cấu hình SQLite theo chuẩn an toàn cao:
1. **Chế độ Write-Ahead Logging (WAL):**
   ```sql
   PRAGMA journal_mode = WAL;
   PRAGMA busy_timeout = 5000;
   ```
   Cơ chế WAL cho phép nhiều tiến trình đọc dữ liệu đồng thời mà không bị khóa bởi tiến trình ghi, loại bỏ triệt để lỗi `database is locked`.
2. **Quản lý kết nối riêng biệt (Per-thread Connection):**
   `DatabaseService` trong ứng dụng Desktop sử dụng `threading.local()` để cấp phát connection riêng cho từng luồng thực thi, đảm bảo an toàn tuyệt đối khi các worker nền truy vấn song song.

---

## 4.4. Hiện thực hóa giao diện người dùng PySide6

Ứng dụng Desktop được thiết kế với chuẩn thẩm mỹ **Modern Dark Enterprise Cybersecurity**:
- **Sidebar cố định bên trái:** Cung cấp menu chuyển trang mượt mà kèm huy hiệu bảo mật `🔒 ZERO RAW LEAK`.
- **TitleBar đa năng:** Hiển thị trực quan trạng thái sống của Agent (Heartbeat), tình trạng sẵn sàng của mô hình Qwen qua Ollama và nút bật/tắt bảo vệ một chạm.
- **Khay hệ thống (System Tray Icon):** Khi người dùng nhấp nút đóng cửa sổ `X`, ứng dụng không tắt mà tự động thu nhỏ xuống khay hệ thống góc phải màn hình kèm thông báo Native Balloon, tiếp tục duy trì khả năng giám sát ngầm liên tục.
- **Hộp thoại xác nhận can thiệp (ActionConfirmDialog):** Triển khai nguyên tắc **Human-in-the-Loop**, yêu cầu người dùng phải tích chọn xác nhận rõ ràng trước khi hệ thống thực thi hành động cách ly tệp hoặc kết thúc tiến trình.

---

## 4.5. Hiện thực hóa Vòng lặp Agent OODA Loop và Gọi công cụ (Tool Calling)

Trang Trợ lý AI (`AssistantPage`) kết nối với lớp thực thi `AIWorker` (chạy trên `QThread` độc lập):
1. Khi người dùng đặt câu hỏi, `AIWorker` gửi yêu cầu đến Ollama `/api/chat` kèm danh mục 5 công cụ định dạng chuẩn JSON Schema:
   - `get_alert_detail(alert_id)`: Đọc chi tiết và bằng chứng sự cố.
   - `get_process_info(pid)`: Truy vấn thông tin tài nguyên và file mở của tiến trình.
   - `get_file_events(limit, kind)`: Lấy lịch sử thao tác tệp gần đây.
   - `get_risk_summary()`: Tổng hợp số liệu cảnh báo và chỉ số rủi ro.
   - `generate_security_report()`: Tạo báo cáo tổng quan.
2. Khi mô hình Qwen 3.5 4B quyết định gọi công cụ, hệ thống bắt tín hiệu, thực thi hàm Python an toàn và gửi kết quả JSON ngược lại cho mô hình.
3. Giao diện chat hiển thị rõ ràng huy hiệu minh chứng nguồn dữ liệu (Provenance): *"Dữ liệu đã được kiểm chứng qua công cụ cục bộ: `get_risk_summary`"*, đảm bảo câu trả lời luôn trung thực, chính xác và có căn cứ xác thực từ hệ điều hành.
